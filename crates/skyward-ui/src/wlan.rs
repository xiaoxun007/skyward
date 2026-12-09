//! The WLAN networks the recovery has joined, kept between its starts: a
//! file of its own on /metadata, apart from the settings, so that the
//! networks a phone joined stand whatever becomes of the settings' file.
//! Each is kept with the password it was joined with, which what is printed
//! of it leaves out, as a password typed on the pages is left out: the file
//! lies on /metadata, which the recovery keeps read-only but while it is
//! written. The same network is kept once, by its name and how it is
//! protected.

use crate::app::Secret;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use skyward_net::supplicant::Security;

/// The networks kept, as their file holds them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    pub wlan: Vec<SavedNetwork>,
}

/// One network kept: its name, how it is protected, and the password it
/// was joined with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedNetwork {
    /// The network's name as the pages show it, which is what is joined
    /// again: a name no network can have is put right as it is shown.
    pub ssid: String,
    pub security: Security,
    /// The password it was joined with, in the clear; empty for a network
    /// that takes none.
    #[serde(default)]
    pub password: Secret,
    /// The network answered no scan that named it when it was kept, which
    /// is what a network hidden from the scans does. Joining scans for it
    /// by name either way, so this records what was found rather than what
    /// a join does.
    #[serde(default)]
    pub hidden: bool,
}

impl Saved {
    /// Read the networks as [`Saved::text`] writes them.
    pub fn read(text: &str) -> Result<Saved> {
        serde_json::from_str(text).context("read the kept WLAN networks")
    }

    /// The networks as their file holds them.
    pub fn text(&self) -> String {
        serde_json::to_string_pretty(self).expect("kept networks always make JSON") + "\n"
    }

    /// Keep a network with the others, joined with `password`: one of the
    /// same name and protection takes its place, as a password typed for it
    /// afresh does, and one kept hidden is kept so. Answers whether that
    /// changed the networks kept.
    pub(crate) fn remember(&mut self, ssid: &str, security: Security, password: &str) -> bool {
        match self.wlan.iter_mut().find(|kept| kept.ssid == ssid && kept.security == security) {
            Some(kept) if kept.password.0 == password => false,
            Some(kept) => {
                kept.password = Secret(password.into());
                true
            }
            None => {
                self.wlan.push(SavedNetwork { ssid: ssid.into(), security, password: Secret(password.into()), hidden: false });
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The networks as the file of a phone that has joined three holds
    /// them.
    const KEPT: &str = r#"{
  "wlan": [
    {
      "ssid": "88_Wi-Fi5",
      "security": "psk",
      "password": "qw1234567",
      "hidden": false
    },
    {
      "ssid": "Skyward客厅",
      "security": "sae",
      "password": "short",
      "hidden": true
    },
    {
      "ssid": "FreeWiFi",
      "security": "open",
      "password": "",
      "hidden": false
    }
  ]
}
"#;

    fn kept(ssid: &str, security: Security, password: &str) -> SavedNetwork {
        SavedNetwork { ssid: ssid.into(), security, password: Secret(password.into()), hidden: false }
    }

    #[test]
    fn the_networks_go_round_through_their_file() {
        let saved = Saved::read(KEPT).unwrap();
        assert_eq!(saved.wlan.len(), 3);
        assert_eq!(saved.wlan[0], kept("88_Wi-Fi5", Security::Psk, "qw1234567"));
        assert_eq!(saved.wlan[1], SavedNetwork { hidden: true, ..kept("Skyward客厅", Security::Sae, "short") });
        assert_eq!(saved.wlan[2], kept("FreeWiFi", Security::Open, ""), "a network that takes no password is kept with none");
        assert_eq!(Saved::read(&saved.text()).unwrap(), saved, "as they are written, so they read");
        assert_eq!(saved.text(), KEPT, "in the shape the file has");
    }

    #[test]
    fn a_file_that_names_no_networks_is_a_recovery_that_has_joined_none() {
        assert_eq!(Saved::read("{}").unwrap(), Saved::default());
        assert_eq!(Saved::read(r#"{"wlan":[]}"#).unwrap(), Saved::default());
        assert!(Saved::read("wlan = []").is_err(), "not JSON");
        assert!(Saved::read(r#"{"wlan":[{"ssid":"Skyward","security":"wpa4","password":""}]}"#).is_err(), "a protection there is no name for");
        assert!(Saved::read(r#"{"wlan":[{"security":"psk","password":"secret"}]}"#).is_err(), "a network with no name");
    }

    #[test]
    fn a_network_is_kept_once_by_its_name_and_protection() {
        let mut saved = Saved::default();
        assert!(saved.remember("Skyward", Security::Psk, "secret12"), "a network not kept is added");
        assert!(!saved.remember("Skyward", Security::Psk, "secret12"), "the one kept is left as it is");
        // The same name protected otherwise is another network, as a router
        // offering both WPA2 and WPA3 makes it.
        assert!(saved.remember("Skyward", Security::Sae, "secret12"));
        assert_eq!(saved.wlan.len(), 2);
        // A password typed afresh takes the place of the one kept.
        assert!(saved.remember("Skyward", Security::Psk, "another1"));
        assert_eq!(saved.wlan.len(), 2, "the entry is replaced, not added");
        assert_eq!(saved.wlan[0].password, Secret("another1".into()));
        assert!(!saved.remember("Skyward", Security::Psk, "another1"));
    }

    #[test]
    fn a_network_kept_hidden_is_kept_hidden_when_it_is_joined_again() {
        let mut saved = Saved::read(KEPT).unwrap();
        assert!(saved.remember("Skyward客厅", Security::Sae, "another"));
        assert_eq!(saved.wlan[1], SavedNetwork { hidden: true, ..kept("Skyward客厅", Security::Sae, "another") });
    }

    #[test]
    fn what_is_printed_of_a_kept_network_leaves_its_password_out() {
        let printed = format!("{:?}", kept("Skyward", Security::Psk, "secret12"));
        assert!(printed.contains("password: Secret(8 characters)"), "{printed}");
        assert!(!printed.contains("secret12"), "{printed}");
    }
}
