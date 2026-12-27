//! Logging of the agent and its helpers, to stderr. When that is the journal, each line starts with
//! its syslog priority as `<N>`, which systemd takes off again (sd-daemon(3)), so `journalctl -p
//! warning` works, and there are no colors or timestamps. `RUST_LOG` overrides the default `info`.

use std::fmt;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;

use tracing::{Event, Level, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, format};
use tracing_subscriber::registry::LookupSpan;

/// Syslog's `err`
const ERROR: u8 = 3;

/// Log from now on
pub fn init() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr);
    if to_journal() {
        builder.with_ansi(false).event_format(Prioritized(format().without_time())).init();
    } else {
        builder.init();
    }
}

/// Print why the program failed to stderr
pub fn print_error(message: &str) {
    if to_journal() { eprint!("{}", prefixed(ERROR, message)) } else { eprintln!("{message}") }
}

/// Whether stderr is the journal: systemd names its device and inode in `JOURNAL_STREAM`. The
/// variable alone isn't enough, as programs started from a service inherit it.
fn to_journal() -> bool {
    let Some(stream) = std::env::var_os("JOURNAL_STREAM") else { return false };
    let stderr = std::io::stderr().as_fd().try_clone_to_owned().and_then(|fd| std::fs::File::from(fd).metadata());
    stderr.is_ok_and(|m| stream == *format!("{}:{}", m.dev(), m.ino()))
}

/// Another format's lines behind their priority
struct Prioritized<F>(F);

impl<S, N, F> FormatEvent<S, N> for Prioritized<F>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(&self, ctx: &FmtContext<'_, S, N>, mut writer: Writer<'_>, event: &Event<'_>) -> fmt::Result {
        let mut text = String::new();
        self.0.format_event(ctx, Writer::new(&mut text), event)?;
        writer.write_str(&prefixed(priority(event.metadata().level()), &text))
    }
}

fn priority(level: &Level) -> u8 {
    match *level {
        Level::ERROR => ERROR,
        Level::WARN => 4,
        Level::INFO => 6,
        Level::DEBUG | Level::TRACE => 7,
    }
}

/// `text` with every line behind `<priority>`: each is a journal entry of its own, and a line break
/// (for the journal also a NUL) in logged data can't pass for one with another priority
fn prefixed(priority: u8, text: &str) -> String {
    text.trim_end_matches('\n').split(['\n', '\0']).map(|line| format!("<{priority}>{line}\n")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn every_line_has_its_priority_and_no_colors() {
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(Level::TRACE)
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .event_format(Prioritized(format().without_time().with_target(false)))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!("broken");
            tracing::warn!(source = "x", "two\n<0>lines\0<1>more");
            tracing::info!("fine");
            tracing::debug!("detail");
        });
        let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(
            lines,
            [
                "<3>ERROR broken",
                "<4> WARN two",
                "<4><0>lines",
                "<4><1>more source=\"x\"",
                "<6> INFO fine",
                "<7>DEBUG detail"
            ]
        );
    }
}
