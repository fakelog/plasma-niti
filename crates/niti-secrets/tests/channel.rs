use std::{fs::File, io::Write, time::Duration};

use niti_secrets::{channel, Authorization, Failure};

#[tokio::test]
async fn fragmented_4096_bytes_commit_only_at_eof() {
    let grant = Authorization::granted();
    let (fd, _lease, pending) = channel(&grant, 30000).unwrap();
    let mut writer = File::from(fd);
    let other = writer.try_clone().unwrap();
    writer.write_all(&[1; 2048]).unwrap();
    writer.write_all(&[2; 2048]).unwrap();
    drop(writer);
    let receive = pending.receive(|data| {
        assert!(data.len() == 4096 && data[..2048] == [1; 2048] && data[2048..] == [2; 2048]);
        Ok(())
    });
    tokio::pin!(receive);
    tokio::select! {
        biased;
        _ = &mut receive => panic!("committed with a writer still open"),
        _ = std::future::ready(()) => {}
    }
    drop(other);
    assert_eq!(receive.await, Ok(()));
}

#[tokio::test]
async fn excess_input_closes_reader_without_waiting_for_eof() {
    let grant = Authorization::granted();
    let (fd, _lease, pending) = channel(&grant, 30000).unwrap();
    let mut writer = File::from(fd);
    let task = tokio::task::spawn_blocking(move || {
        writer.write_all(&[0; 4097]).unwrap();
        writer
    });
    assert_eq!(pending.receive(|_| panic!("oversized commit")).await, Err(Failure::InvalidArg));
    let mut writer = task.await.unwrap();
    assert_eq!(writer.write(&[0]).unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
}

#[tokio::test(start_paused = true)]
async fn expiry_includes_time_before_first_read() {
    let grant = Authorization::granted();
    let (fd, _lease, pending) = channel(&grant, 50).unwrap();
    File::from(fd).write_all(&[1]).unwrap();
    tokio::time::advance(Duration::from_millis(50)).await;
    assert_eq!(pending.receive(|_| panic!("expired commit")).await, Err(Failure::ServiceUnavailable));
}

#[tokio::test(start_paused = true)]
async fn partial_input_neither_commits_nor_renews_the_deadline() {
    let grant = Authorization::granted();
    let (fd, _lease, pending) = channel(&grant, 50).unwrap();
    let mut writer = File::from(fd);
    tokio::time::advance(Duration::from_millis(40)).await;
    writer.write_all(&[1]).unwrap();
    let receive = pending.receive(|_| panic!("partial commit"));
    tokio::pin!(receive);
    tokio::select! {
        biased;
        _ = &mut receive => panic!("finished before EOF or expiry"),
        _ = std::future::ready(()) => {}
    }
    tokio::time::advance(Duration::from_millis(10)).await;
    drop(writer);
    assert_eq!(receive.await, Err(Failure::ServiceUnavailable));
}

#[tokio::test]
async fn losing_authorization_closes_all_pending_readers_without_eof() {
    let grant = Authorization::granted();
    let (first, _first_lease, first_pending) = channel(&grant, 30000).unwrap();
    let (second, _second_lease, second_pending) = channel(&grant, 30000).unwrap();
    let mut writers = [File::from(first), File::from(second)];
    writers[0].write_all(&[1]).unwrap();
    let receive = async {
        for pending in [first_pending, second_pending] {
            let result = pending.receive(|_| panic!("unauthorized commit")).await;
            assert_eq!(result, Err(Failure::AuthRequired));
        }
    };
    tokio::pin!(receive);
    tokio::select! {
        biased;
        _ = &mut receive => panic!("authorization still active"),
        _ = std::future::ready(()) => {}
    }
    drop(grant);
    tokio::select! {
        biased;
        _ = &mut receive => {}
        _ = std::future::ready(()) => panic!("revocation waited for EOF"),
    }
    for mut writer in writers {
        assert_eq!(writer.write(&[0]).unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    }
}

#[tokio::test]
async fn revocation_wins_over_queued_eof() {
    let grant = Authorization::granted();
    let (fd, lease, pending) = channel(&grant, 30000).unwrap();
    File::from(fd).write_all(&[1]).unwrap();
    drop(lease);
    assert_eq!(pending.receive(|_| panic!("cancelled commit")).await, Err(Failure::Cancelled));
}
