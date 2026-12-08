use std::future::pending;
use std::pin::Pin;
use std::time::Duration;

use tokio::time::{Instant, Sleep};

pub struct Clock {
    last: Instant,
    seconds: u64,
    sleep: Pin<Box<Sleep>>,
}

impl Clock {
    pub fn new(seconds: u64) -> Self {
        let now = Instant::now();
        let due = if seconds == 0 {
            now
        } else {
            now + Duration::from_secs(seconds)
        };
        Self {
            last: now,
            seconds,
            sleep: Box::pin(tokio::time::sleep_until(due)),
        }
    }

    pub fn set_interval(&mut self, seconds: u64) {
        if self.seconds == seconds {
            return;
        }
        let was_off = self.seconds == 0;
        self.seconds = seconds;
        if seconds > 0 {
            if was_off {
                self.last = Instant::now();
            }
            self.sleep
                .as_mut()
                .reset(self.last + Duration::from_secs(seconds));
        }
    }

    pub async fn tick(&mut self) {
        if self.seconds == 0 {
            pending::<()>().await;
            return;
        }
        self.sleep.as_mut().await;
        let now = Instant::now();
        self.last = now;
        self.sleep
            .as_mut()
            .reset(now + Duration::from_secs(self.seconds));
    }
}
