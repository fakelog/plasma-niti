import pathlib
import socket
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[4] / "sfera/tests/e2e/harness"))
import secret_service_double as fixture


def pause(point):
    if pathlib.Path(point).is_socket():
        with socket.socket(socket.AF_UNIX) as barrier:
            barrier.connect(point)
            if barrier.recv(1) != b"1":
                raise RuntimeError("fixture disconnected")


def search(attributes):
    result = search_items(attributes)
    pause("search")
    return result


def record(entry):
    record_call(entry)
    if "create_item" in entry:
        pause("write")


search_items = fixture.STORE.search
record_call = fixture.STORE.record
fixture.STORE.search = search
fixture.STORE.record = record
fixture.main()
