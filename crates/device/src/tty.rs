//! The controlling terminal, for phrases and PINs. Secrets are read here and nowhere
//! else: never from stdin, never from arguments, never echoed.

use std::io::{BufRead, BufReader, Write};
use std::sync::Mutex;
use zeroize::Zeroizing;

pub trait Tty: Send + Sync {
    /// Print to the terminal (not stdout, which may be a pipe or a log).
    fn show(&self, text: &str) -> std::io::Result<()>;
    fn read_line(&self, prompt: &str) -> std::io::Result<String>;
    /// Read with echo off.
    fn read_secret(&self, prompt: &str) -> std::io::Result<Zeroizing<String>>;
}

/// `/dev/tty`.
pub struct DevTty;

impl DevTty {
    fn open() -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
    }

    fn prompt_and_read(prompt: &str, echo: bool) -> std::io::Result<Zeroizing<String>> {
        let mut tty = DevTty::open()?;
        tty.write_all(prompt.as_bytes())?;
        tty.flush()?;
        // Echo still on if this fails: the secret is not read. Once off, the guard
        // turns it back on however this returns (MED-8).
        let _echo_off = if echo {
            None
        } else {
            Some(EchoOff::new(&tty)?)
        };
        // Room up front so a long line is not copied as the buffer grows.
        let mut line = Zeroizing::new(String::with_capacity(1024));
        BufReader::new(tty.try_clone()?).read_line(&mut line)?;
        let end = line.trim_end_matches(['\r', '\n']).len();
        line.truncate(end);
        Ok(line)
    }
}

/// `stty`, by its path: never whichever one `PATH` finds first.
const STTY: &str = "/bin/stty";

/// Run `stty {arg}` on `tty`.
fn stty(tty: &std::fs::File, arg: &str) -> std::io::Result<()> {
    let status = std::process::Command::new(STTY)
        .arg(arg)
        .stdin(tty.try_clone()?)
        .status()?;
    stty_ok(arg, status)
}

/// Echo off on the terminal while this lives; on again when it drops, on every path
/// out of a secret read (an error, a panic).
struct EchoOff<'a>(&'a std::fs::File);

impl<'a> EchoOff<'a> {
    fn new(tty: &'a std::fs::File) -> std::io::Result<EchoOff<'a>> {
        stty(tty, "-echo")?;
        Ok(EchoOff(tty))
    }
}

impl Drop for EchoOff<'_> {
    fn drop(&mut self) {
        let _ = stty(self.0, "echo");
        let _ = (&*self.0).write_all(b"\n");
    }
}

/// `stty {arg}` exited with `status`: anything but success is an error, so a secret is
/// never read with echo on.
fn stty_ok(arg: &str, status: std::process::ExitStatus) -> std::io::Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "stty {arg} failed ({status}): not reading a secret with echo on"
        )))
    }
}

impl Tty for DevTty {
    fn show(&self, text: &str) -> std::io::Result<()> {
        let mut tty = DevTty::open()?;
        tty.write_all(text.as_bytes())?;
        tty.flush()
    }

    fn read_line(&self, prompt: &str) -> std::io::Result<String> {
        DevTty::prompt_and_read(prompt, true).map(|s| s.to_string())
    }

    fn read_secret(&self, prompt: &str) -> std::io::Result<Zeroizing<String>> {
        DevTty::prompt_and_read(prompt, false)
    }
}

/// A terminal for tests: answers from a script, and records what was shown and asked.
pub struct ScriptedTty {
    answers: Mutex<std::collections::VecDeque<String>>,
    shown: Mutex<Vec<String>>,
}

impl ScriptedTty {
    pub fn new<I: IntoIterator<Item = S>, S: Into<String>>(answers: I) -> ScriptedTty {
        ScriptedTty {
            answers: Mutex::new(answers.into_iter().map(Into::into).collect()),
            shown: Mutex::new(Vec::new()),
        }
    }

    /// Everything shown and every prompt, in order.
    pub fn shown(&self) -> Vec<String> {
        self.shown.lock().unwrap().clone()
    }

    fn next(&self, prompt: &str) -> std::io::Result<String> {
        self.shown.lock().unwrap().push(prompt.to_string());
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no answer"))
    }
}

impl Tty for ScriptedTty {
    fn show(&self, text: &str) -> std::io::Result<()> {
        self.shown.lock().unwrap().push(text.to_string());
        Ok(())
    }

    fn read_line(&self, prompt: &str) -> std::io::Result<String> {
        self.next(prompt)
    }

    fn read_secret(&self, prompt: &str) -> std::io::Result<Zeroizing<String>> {
        self.next(prompt).map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests {
    use super::stty_ok;

    #[test]
    fn failed_stty_is_an_error() {
        let failed = std::process::Command::new("false").status().unwrap();
        let e = stty_ok("-echo", failed).unwrap_err();
        assert!(e.to_string().contains("echo on"), "{e}");
        let ok = std::process::Command::new("true").status().unwrap();
        stty_ok("-echo", ok).unwrap();
    }
}
