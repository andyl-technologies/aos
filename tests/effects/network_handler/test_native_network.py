"""Checks resolver ownership, link recovery, DHCP/VLAN/bond rendering, and replay safety."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

try:
    from . import common
    from .common import isolated_network, physical, policy, vendor_resolver_link
except ImportError:
    import common
    from common import isolated_network, physical, policy, vendor_resolver_link


class NativeNetworkTests(unittest.TestCase):
    def test_installed_vendor_link_has_the_desired_lexical_identity(self):
        path, target = vendor_resolver_link()
        expected = common.handler.link_identity(path, target)
        self.assertTrue(target.startswith("../"))

        with (
            patch.object(common.handler, "safe_path"),
            patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=0o120777)),
            patch.object(common.handler.os, "readlink", return_value=target),
        ):
            self.assertEqual(common.handler.link_at(path), expected)

        with isolated_network() as (root, args, invocation, commands):
            common.handler.converge(args, invocation)
            owned_state = json.loads(next((root / "state").glob("*.json")).read_text())
            self.assertEqual(owned_state["desired"]["symlinks"][str(path).lstrip("/")], expected)

    def test_relative_and_absolute_links_apply_observe_and_remove(self):
        vendor_path, vendor_target = vendor_resolver_link()
        expected = common.handler.link_identity(vendor_path, vendor_target)
        for relative in [False, True]:
            with self.subTest(relative=relative), isolated_network() as (root, args, invocation, commands):
                path = root / "etc/resolv.conf"
                # Anchor equivalent relative spelling to this private fixture's
                # real parent; the installed /etc spelling is checked above.
                target = os.path.relpath(expected, path.parent) if relative else expected
                path.symlink_to(target)

                common.handler.converge(args, invocation)
                self.assertEqual(os.readlink(path), target)
                owned_state_path = next((root / "state").glob("*.json"))
                owned_state = owned_state_path.read_bytes()
                self.assertEqual(json.loads(owned_state)["desired"]["symlinks"]["etc/resolv.conf"], expected)
                args.action = "observe"
                self.assertEqual(common.handler.converge(args, invocation)["status"], "current")
                self.assertEqual(owned_state_path.read_bytes(), owned_state)

                args.action = invocation["action"] = "remove"
                common.handler.converge(args, invocation)
                self.assertFalse(path.is_symlink())
                self.assertFalse(owned_state_path.exists())

    def test_unowned_foreign_links_and_regular_files_are_not_adopted(self):
        for target in ["/run/foreign.conf", "../../outside", None]:
            with self.subTest(target=target), isolated_network() as (root, args, invocation, commands):
                path = root / "etc/resolv.conf"
                if target is None:
                    path.write_text("administrator resolver\n")
                else:
                    path.symlink_to(target)

                with self.assertRaisesRegex(ValueError, "unowned resolver"):
                    common.handler.converge(args, invocation)

                self.assertEqual(list((root / "state").glob("*.json")), [])
                commands.assert_not_called()
                if target is None:
                    self.assertEqual(path.read_text(), "administrator resolver\n")
                else:
                    self.assertEqual(os.readlink(path), target)

    def test_recorded_conflicts_preserve_ownership_records_for_all_actions(self):
        for replacement in ["/run/foreign.conf", "../../outside", None]:
            with self.subTest(replacement=replacement), isolated_network() as (root, args, invocation, commands):
                common.handler.converge(args, invocation)
                owned_state_path = next((root / "state").glob("*.json"))
                before = owned_state_path.read_bytes()
                path = root / "etc/resolv.conf"
                path.unlink()
                if replacement is None:
                    path.write_text("foreign resolver\n")
                else:
                    path.symlink_to(replacement)
                commands.reset_mock()

                for action in ["apply", "observe", "remove"]:
                    args.action = action
                    with self.assertRaisesRegex(ValueError, "outside its ownership record"):
                        common.handler.converge(args, invocation)
                    self.assertEqual(owned_state_path.read_bytes(), before)
                    commands.assert_not_called()

    def test_interrupted_symlink_apply_recovers_equivalent_relative_target(self):
        with isolated_network() as (root, args, invocation, commands):
            commands.side_effect = RuntimeError("interrupted after link publication")
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                common.handler.converge(args, invocation)
            owned_state_path = next((root / "state").glob("*.json"))
            pending = owned_state_path.read_bytes()
            owned_state = json.loads(pending)
            self.assertFalse(owned_state["complete"])
            expected = owned_state["desired"]["symlinks"]["etc/resolv.conf"]
            path = root / "etc/resolv.conf"
            path.unlink()
            path.symlink_to("../../outside")

            with self.assertRaisesRegex(ValueError, "outside its ownership record"):
                common.handler.converge(args, invocation)
            self.assertEqual(owned_state_path.read_bytes(), pending)
            path.unlink()
            path.symlink_to(os.path.relpath(expected, path.parent))
            commands.side_effect = None
            args.action = "observe"
            self.assertEqual(common.handler.converge(args, invocation)["status"], "retry-safe")
            self.assertEqual(owned_state_path.read_bytes(), pending)

            args.action = "apply"
            common.handler.converge(args, invocation)
            self.assertTrue(json.loads(owned_state_path.read_text())["complete"])
            args.action = "observe"
            self.assertEqual(common.handler.converge(args, invocation)["status"], "current")
            args.action = invocation["action"] = "remove"
            common.handler.converge(args, invocation)
            self.assertFalse(path.is_symlink())

    def test_resolver_link_parent_symlinks_remain_forbidden(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "actual").mkdir()
            (root / "etc").symlink_to("actual", target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "contains symlink"):
                common.handler.link_at(root / "etc/resolv.conf")

    def test_interrupted_resolver_disable_retains_previous_link_custody(self):
        with isolated_network() as (root, args, invocation, commands):
            common.handler.converge(args, invocation)
            invocation["input"]["resolver"]["enabled"] = False
            invocation["revision"] = "1" * 64

            def interrupt_reload(argv):
                if argv[1] == "daemon-reload":
                    raise RuntimeError("interrupted resolver update")

            commands.side_effect = interrupt_reload
            with self.assertRaisesRegex(RuntimeError, "interrupted resolver update"):
                common.handler.converge(args, invocation)
            owned_state_path = next((root / "state").glob("*.json"))
            pending = owned_state_path.read_bytes()
            owned_state = json.loads(pending)
            self.assertFalse(owned_state["complete"])
            self.assertTrue(owned_state["previous"]["resolved"])
            path = root / "etc/resolv.conf"
            expected = path.read_text()
            path.write_text("foreign resolver\n")

            with self.assertRaisesRegex(ValueError, "outside its ownership record"):
                common.handler.converge(args, invocation)
            self.assertEqual(owned_state_path.read_bytes(), pending)
            path.write_text(expected)
            commands.side_effect = None
            args.action = "observe"
            self.assertEqual(common.handler.converge(args, invocation)["status"], "retry-safe")
            args.action = "apply"
            common.handler.converge(args, invocation)
            self.assertIsNone(json.loads(owned_state_path.read_text())["previous"])
            args.action = invocation["action"] = "remove"
            common.handler.converge(args, invocation)
            self.assertFalse(path.exists())

    def test_default_dhcp_preserves_ethernet_names_and_lease_policy(self):
        link = {
            "name": "default-dhcp", "kind": "ethernet",
            "selector": {"kind": "ethernet", "value": "en*"},
            "addressing": {
                "dhcp": True, "addresses": [], "dns": [],
                "dhcp_use_dns": True, "dhcp_use_ntp": True, "dhcp_use_domains": "yes",
            },
        }

        files = common.handler.render(policy([link]))
        text = next(content for name, content in files.items() if name.endswith(".network"))

        self.assertIn('[Match]\nName="en*"\nType=ether\n', text)
        self.assertIn("[Network]\nDHCP=yes\n", text)
        self.assertIn("[DHCPv4]\nUseDNS=yes\nUseNTP=yes\nUseDomains=yes\n", text)

    def test_explicit_selectors_and_unconfigured_dhcp_options_are_unchanged(self):
        self.assertEqual(common.handler.selector({"kind": "ethernet", "value": ""}), "Type=ether\n")
        self.assertEqual(common.handler.selector({"kind": "name", "value": "eth0"}), 'Name="eth0"\n')
        self.assertEqual(common.handler.selector({"kind": "mac", "value": "52:54:00:12:00:01"}), 'MACAddress=52:54:00:12:00:01\n')
        link = physical()
        link["addressing"]["dhcp"] = True

        files = common.handler.render(policy([link]))

        self.assertFalse(any("[DHCPv4]" in text for text in files.values()))

    def test_dhcp_policy_does_not_capture_vlan_attachment_directives(self):
        link = physical()
        link["addressing"].update(dhcp=True, dhcp_use_dns=False, dhcp_use_ntp=False, dhcp_use_domains="route")
        vlan = {"name": "vlan10", "kind": "vlan", "parent": link["selector"], "id": 10, "addressing": {"dhcp": True, "addresses": [], "dns": []}}

        files = common.handler.render(policy([link, vlan]))
        text = next(content for name, content in files.items() if 'Name="eth0"' in content)

        self.assertLess(text.index('VLAN=vlan10'), text.index("[DHCPv4]"))
        self.assertIn("UseDNS=no\nUseNTP=no\nUseDomains=route", text)

    def test_default_matching_and_dhcp_policies_reject_invalid_values(self):
        with self.assertRaisesRegex(ValueError, "Ethernet name pattern"):
            common.handler.selector({"kind": "ethernet", "value": "en*\nName=eth0"})
        for field, invalid in (("dhcp_use_dns", "yes"), ("dhcp_use_ntp", 1), ("dhcp_use_domains", "invalid")):
            with self.subTest(field=field):
                link = physical()
                link["addressing"][field] = invalid
                with self.assertRaisesRegex(ValueError, "DHCPv4"):
                    common.handler.render(policy([link]))

    def test_vlan_parent_preserves_static_addressing_and_mtu(self):
        vlan = {"name": "vlan10", "kind": "vlan", "parent": {"kind": "name", "value": "eth0"}, "id": 10, "addressing": {"dhcp": True, "addresses": [], "dns": []}}
        files = common.handler.render(policy([physical(), vlan]))
        parent = next(text for text in files.values() if 'Name="eth0"' in text)
        self.assertIn('Address=192.0.2.5/24', parent)
        self.assertIn('VLAN=vlan10', parent)
        self.assertIn("MTUBytes=9000", parent)
        self.assertEqual(parent.count("[Network]"), 1)
        self.assertTrue(any("[VLAN]\nId=10" in text for text in files.values()))

    def test_bond_members_and_mode_are_retained(self):
        bond = {"name": "bond0", "kind": "bond", "members": [{"kind": "name", "value": "eth0"}, {"kind": "name", "value": "eth1"}], "mode": "802.3ad", "addressing": {"dhcp": True, "addresses": [], "dns": []}}
        files = common.handler.render(policy([bond]))
        self.assertEqual(sum('Bond=bond0' in text for text in files.values()), 2)
        self.assertTrue(any("Mode=802.3ad" in text for text in files.values()))

    def test_metadata_route_remains_after_network_directives(self):
        link = physical()
        link["addressing"].update(link_local="ipv4", ipv4_link_local_route=True)
        files = common.handler.render(policy([link]))
        text = next(content for name, content in files.items() if name.endswith(".network"))
        self.assertIn("LinkLocalAddressing=ipv4\nIPv6AcceptRA=no\n", text)
        self.assertIn("[Route]\nDestination=169.254.0.0/16\nScope=link", text)
        self.assertLess(text.index("DNS="), text.index("[Route]"))

    def test_ipv4_link_local_dhcp_restricts_dhcp_to_ipv4_and_disables_ipv6_ra(self):
        link = {
            "name": "initrd-dhcp",
            "kind": "ethernet",
            "selector": {"kind": "ethernet"},
            "addressing": {
                "dhcp": True,
                "addresses": [],
                "dns": [],
                "link_local": "ipv4",
                "ipv4_link_local_route": True,
            },
        }
        files = common.handler.render(policy([link]))
        text = next(content for name, content in files.items() if name.endswith(".network"))
        self.assertIn("[Network]\nDHCP=ipv4\nLinkLocalAddressing=ipv4\nIPv6AcceptRA=no\n", text)

    def test_resolver_preserves_transport_and_local_discovery_policy(self):
        for dnssec in ("yes", "no", "allow-downgrade"):
            with self.subTest(dnssec=dnssec):
                configuration = policy([])
                configuration["resolver"]["dnssec"] = dnssec

                files = common.handler.render(configuration)

                self.assertEqual(
                    files["etc/systemd/resolved.conf.d/50-aos-native.conf"],
                    '[Resolve]\nDNS=192.0.2.53\nDomains="example.test"\n'
                    f"DNSSEC={dnssec}\nDNSOverTLS=opportunistic\n"
                    "MulticastDNS=no\nLLMNR=no\n",
                )

    def test_disabled_resolver_retains_explicit_libc_dns(self):
        configuration = policy([])
        configuration["resolver"]["enabled"] = False
        files = common.handler.render(configuration)
        self.assertEqual(files["etc/resolv.conf"], "nameserver 192.0.2.53\nsearch example.test\n")
        self.assertFalse(any("resolved.conf" in path for path in files))

    def test_renderer_rejects_directive_injection(self):
        configuration = policy([physical()])
        configuration["resolver"]["search"] = ["example.test\nDNSSEC=no"]
        with self.assertRaises(ValueError):
            common.handler.render(configuration)

    def test_replay_accepts_only_recorded_partial_files(self):
        owned_state = {"desired": {"files": {"etc/systemd/network/unit": "new"}}, "previous": {"files": {"etc/systemd/network/unit": "old"}}}
        with patch.object(common.handler, "link_at", return_value=None), patch.object(common.handler, "read", return_value="old"):
            self.assertFalse(common.handler.checked(owned_state))
        with patch.object(common.handler, "link_at", return_value=None), patch.object(common.handler, "read", return_value="foreign"):
            with self.assertRaises(ValueError):
                common.handler.checked(owned_state)

    def test_empty_bootstrap_uses_native_invocation_and_observation(self):
        invocation = {"id": "fixture", "revision": "0" * 64, "effect": {"identity": ["fixture", "network", "bootstrap", "empty"]}, "input": {"configuration": None}, "action": "apply", "previous": None}
        result = subprocess.run([sys.executable, str(common.SOURCE), "observe"], input=json.dumps(invocation), capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout), {"status": "current", "outputs": {"resource": "systemd-network-bootstrap-empty"}})
