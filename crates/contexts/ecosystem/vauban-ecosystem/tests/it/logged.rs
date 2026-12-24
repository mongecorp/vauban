//! What a spec's own thread logs, heard by one listener for the whole test process: whether a
//! line is logged at all never depends on what the specs beside it listen to.

use std::cell::RefCell;
use std::io::Write;
use std::sync::{Arc, Mutex, Once};

thread_local! {
    static HEARD: RefCell<Option<Arc<Mutex<Vec<u8>>>>> = const { RefCell::new(None) };
}

/// Writes to the log of the spec listening on this thread, if one is.
struct ToTheListeningSpec;

impl Write for ToTheListeningSpec {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        HEARD.with(|heard| {
            if let Some(heard) = heard.borrow().as_ref() {
                heard
                    .lock()
                    .expect("the log is not poisoned")
                    .extend_from_slice(line);
            }
        });
        Ok(line.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What is logged on this thread from now until it is dropped.
pub struct Logged(Arc<Mutex<Vec<u8>>>);

impl Logged {
    pub fn listening() -> Self {
        static LISTENER: Once = Once::new();
        LISTENER.call_once(|| {
            let listener = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(|| ToTheListeningSpec)
                .finish();
            tracing::subscriber::set_global_default(listener)
                .expect("no other listener is set for the test process");
        });
        let heard = Arc::default();
        HEARD.with(|listening| *listening.borrow_mut() = Some(Arc::clone(&heard)));
        Self(heard)
    }

    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("the log is not poisoned").clone())
            .expect("a log is UTF-8")
    }
}

impl Drop for Logged {
    fn drop(&mut self) {
        HEARD.with(|listening| *listening.borrow_mut() = None);
    }
}
