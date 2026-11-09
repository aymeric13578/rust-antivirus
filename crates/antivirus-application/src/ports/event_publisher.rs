use antivirus_domain::scanning::ScanEvent;

/// Port : réception des événements de scan (progression, journal, interface).
pub trait EventPublisher: Send + Sync {
    fn publish(&self, event: ScanEvent);
}
