//! `install` and the login service, through the real binary.
//!
//! `launchctl` and `systemctl` are stand-ins first on `PATH`: they answer from
//! a file and log their arguments, so no test reaches the user's own service.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use crate::support;

struct Machine {
    root: tempfile::TempDir,
}

impl Machine {
    /// A home, and a service manager whose loaded unit is `loaded` in `root`.
    fn new(loaded: &str) -> anyhow::Result<Self> {
        let root = tempfile::tempdir()?;
        let unit = root.path().join(loaded);
        for dir in ["bin", "home/.grok", "home/.config"] {
            std::fs::create_dir_all(root.path().join(dir))?;
        }
        std::fs::create_dir_all(unit.parent().unwrap_or(root.path()))?;
        std::fs::write(&unit, "unit")?;
        std::fs::write(
            root.path().join("loaded"),
            format!(
                "\tpath = {}\nFragmentPath={}\n",
                unit.display(),
                unit.display()
            ),
        )?;
        for tool in ["launchctl", "systemctl"] {
            let path = root.path().join("bin").join(tool);
            std::fs::write(
                &path,
                "#!/bin/sh\necho \"$*\" >>\"$SERVICE_ROOT/log\"\ncase \"$*\" in\n  print*|*show*) cat \"$SERVICE_ROOT/loaded\" ;;\n  *) exit 1 ;;\nesac\n",
            )?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
        }
        Ok(Self { root })
    }

    fn install(&self, args: &[&str]) -> anyhow::Result<std::process::Output> {
        let home = self.root.path().join("home");
        let config = home.join(".config/hippius-mem.toml");
        std::fs::write(
            &config,
            format!(
                "team = \"t\"\nbucket = \"b\"\naccess_key_id = \"a\"\nsecret = \"s\"\n\
                 team_key_hex = \"{}\"\nauthor_seed_hex = \"{}\"\n",
                "11".repeat(32),
                "22".repeat(32)
            ),
        )?;
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600))?;
        Ok(support::binary()
            .arg("install")
            .args(args)
            .env("HOME", &home)
            .env("HIPPIUS_MEM_CONFIG", &config)
            .env("SERVICE_ROOT", self.root.path())
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.root.path().join("bin").display()),
            )
            .env_remove("HERMES_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .current_dir(&home)
            .output()?)
    }

    /// The service commands that change something.
    fn changes(&self) -> anyhow::Result<Vec<String>> {
        Ok(std::fs::read_to_string(self.root.path().join("log"))?
            .lines()
            .filter(|line| !line.starts_with("print") && !line.contains("show"))
            .map(str::to_owned)
            .collect())
    }
}

fn unit_in_home() -> PathBuf {
    Path::new("home").join(if cfg!(target_os = "macos") {
        "Library/LaunchAgents/ai.hippius.mem.plist"
    } else {
        ".config/systemd/user/ai.hippius.mem.service"
    })
}

/// With `HOME` set elsewhere (a test, a second profile), neither wiring nor
/// unwiring a client touches the service the user's own home set up.
#[test]
fn another_homes_login_service_is_left_alone() -> anyhow::Result<()> {
    let machine = Machine::new("other-home/ai.hippius.mem.unit")?;
    let installed = machine.install(&["--agent", "grok"])?;
    let err = String::from_utf8_lossy(&installed.stderr);
    assert!(installed.status.success(), "{err}");
    assert!(err.contains("for another home directory"), "{err}");
    assert!(err.contains("stop it with"), "{err}");
    assert_eq!(machine.changes()?, Vec::<String>::new());

    let removed = machine.install(&["--uninstall", "--agent", "grok"])?;
    assert!(removed.status.success(), "{removed:?}");
    assert_eq!(machine.changes()?, Vec::<String>::new());
    Ok(())
}

/// A home whose own unit file exists keeps it when another home's service is the
/// one that is loaded.
#[test]
fn a_refused_install_keeps_this_homes_unit_file() -> anyhow::Result<()> {
    let machine = Machine::new("other-home/ai.hippius.mem.unit")?;
    let own = machine.root.path().join(unit_in_home());
    std::fs::create_dir_all(own.parent().unwrap_or(machine.root.path()))?;
    std::fs::write(&own, "mine")?;
    let installed = machine.install(&["--agent", "grok"])?;
    assert!(installed.status.success(), "{installed:?}");
    assert_eq!(std::fs::read_to_string(&own).ok().as_deref(), Some("mine"));
    Ok(())
}

/// The service this home set up is still stopped once no client uses it.
#[test]
fn this_homes_login_service_is_stopped() -> anyhow::Result<()> {
    let unit = unit_in_home();
    let machine = Machine::new(&unit.to_string_lossy())?;
    let removed = machine.install(&["--uninstall", "--agent", "grok"])?;
    assert!(removed.status.success(), "{removed:?}");
    let changes = machine.changes()?;
    assert!(
        changes
            .iter()
            .any(|line| line.contains("bootout") || line.contains("disable")),
        "{changes:?}"
    );
    assert!(!machine.root.path().join(unit).exists());
    Ok(())
}
