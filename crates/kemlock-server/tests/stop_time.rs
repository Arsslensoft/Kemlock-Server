//! A stop waits for the requests in flight and then for the mail still to send, 30 seconds each
//! (`listener.rs`, `app.rs`). Every deployment that can say so gives the server that long, or it
//! is killed with the mail unsent.

#[test]
fn every_deployment_gives_the_server_time_to_stop() {
    for (file, text, setting) in [
        (
            "compose.yaml",
            include_str!("../../../compose.yaml"),
            "stop_grace_period: 70s",
        ),
        (
            "deploy/proxy/traefik/compose.yaml",
            include_str!("../../../deploy/proxy/traefik/compose.yaml"),
            "stop_grace_period: 70s",
        ),
        (
            "the Helm chart",
            include_str!("../../../deploy/helm/kemlock-server/templates/deployment.yaml"),
            "terminationGracePeriodSeconds: 70",
        ),
        (
            "deploy/systemd/kemlock.service",
            include_str!("../../../deploy/systemd/kemlock.service"),
            "TimeoutStopSec=70",
        ),
        (
            "the Proxmox unit",
            include_str!("../../../deploy/proxmox/install/kemlock-server-install.sh"),
            "TimeoutStopSec=70",
        ),
        (
            "the Podman unit",
            include_str!("../../../deploy/podman/kemlock.container"),
            "--stop-timeout=70",
        ),
        (
            "the Unraid template",
            include_str!("../../../deploy/unraid/kemlock-server.xml"),
            "--stop-timeout=70",
        ),
        (
            "the Home Assistant add-on",
            include_str!("../../../deploy/home-assistant/kemlock-server/config.yaml"),
            "timeout: 70",
        ),
    ] {
        assert!(text.contains(setting), "{file} lacks {setting}");
    }
}
