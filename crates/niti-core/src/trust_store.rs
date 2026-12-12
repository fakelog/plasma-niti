use zbus::proxy;

pub const SERVICE: &str = "org.niti.TrustStore1";
pub const OBJECT_PATH: &str = "/org/niti/TrustStore1";

pub type TrustCandidateRow = (String, String, String, bool, bool);

#[proxy(
    interface = "org.niti.TrustStore1",
    default_service = "org.niti.TrustStore1",
    default_path = "/org/niti/TrustStore1"
)]
pub trait TrustStore {
    fn list_managed_trust_candidates(&self) -> zbus::Result<Vec<TrustCandidateRow>>;
}
