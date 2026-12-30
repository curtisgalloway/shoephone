// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The user CA as the core knows it ([`shoephone_approver::ca`]), plus the
//! files that hold private keys on a normal machine.

use std::path::Path;

pub use shoephone_approver::ca::*;

/// Loading and writing the CA key file.
pub trait UserCaFiles: Sized {
    /// Load the CA from an unencrypted OpenSSH private key file.
    fn from_openssh_file(path: &Path) -> Result<Self, Error>;

    /// Write the private key, unencrypted, for the enrollment command. The
    /// caller is responsible for the file's mode and owner.
    fn write_openssh_file(&self, path: &Path) -> Result<(), Error>;
}

impl UserCaFiles for UserCa {
    fn from_openssh_file(path: &Path) -> Result<Self, Error> {
        let pem = std::fs::read(path).map_err(Error::Io)?;
        Self::from_openssh(&pem)
    }

    fn write_openssh_file(&self, path: &Path) -> Result<(), Error> {
        let pem = self.private_key_text()?;
        write_new_private(path, pem.as_bytes())
    }
}

/// Create a private key file that did not exist before, mode 0600, never
/// following a symlink and never truncating. A check-then-write with a
/// truncating open has a window in which a planted symlink or a racing
/// second run replaces the key; `create_new` closes it.
pub fn write_new_private(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(path).map_err(Error::Io)?;
    f.write_all(bytes).map_err(Error::Io)?;
    f.sync_all().map_err(Error::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_file_round_trips_and_rejects_the_wrong_material() {
        let ca = UserCa::generate("shoephone user CA").unwrap();
        let dir = std::env::temp_dir().join(format!("shoephone-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("user_ca");
        ca.write_openssh_file(&path).unwrap();
        let again = UserCa::from_openssh_file(&path).unwrap();
        assert_eq!(again.fingerprint(), ca.fingerprint());
        assert!(
            matches!(ca.write_openssh_file(&path), Err(Error::Io(ref e)) if e.kind() == std::io::ErrorKind::AlreadyExists),
            "never overwrites an existing key"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(
            again.public_key_line().unwrap(),
            ca.public_key_line().unwrap()
        );
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(matches!(
            UserCa::from_openssh_file(Path::new("/nonexistent/user_ca")),
            Err(Error::Io(_))
        ));
        assert!(matches!(
            UserCa::from_openssh(b"not a key"),
            Err(Error::Key(_))
        ));
    }
}
