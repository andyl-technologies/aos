"""Shared context, Hub CLI wrappers, and HTTP/token helpers for hub-oci."""

from dataclasses import dataclass
import json
import shlex
import textwrap


@dataclass
class HubOciContext:
    """Carries fleet machines and Nix-injected tool/fixture paths across phases."""

    hub: object
    publisher: object
    consumer: object
    AOS_PKG: str
    AOS_VERSION: str
    APR_PKG: str
    AOS_HUB_PKG: str
    CONTAINERD_PKG: str
    COREUTILS_PKG: str
    CURL_PKG: str
    GAWK_PKG: str
    GIT_PKG: str
    GREP_PKG: str
    JQ_PKG: str
    NERDCTL_PKG: str
    NERDCTL: str
    NIX_PKG: str
    OPENSSH_PKG: str
    PYTHON3_PKG: str
    RUNC_PKG: str
    SQLITE_PKG: str
    SYSTEMD_PKG: str
    UTIL_LINUX_PKG: str
    PUBLICATION_INPUTS_BASENAME: str
    PROBE_PUBLIC_KEY: str
    FIXTURE_TOOL_CLOSURE_INFO: str
    FIXTURE_TOOL_PROJECT: str
    FIXTURE_TOOL: str
    FIXTURES_SETUP_PREAMBLE: str

    @property
    def AOS(self) -> str:
        return f"{self.AOS_PKG}/bin/aos"

    @property
    def APR(self) -> str:
        return f"{self.APR_PKG}/bin/apr"

    @property
    def CURL(self) -> str:
        return f"{self.CURL_PKG}/bin/curl --cacert /etc/ssl/certs/ca-certificates.crt"

    @property
    def JQ(self) -> str:
        return f"{self.JQ_PKG}/bin/jq"

    @property
    def MOUNT(self) -> str:
        return f"{self.UTIL_LINUX_PKG}/bin/mount"

    @property
    def HUB(self) -> str:
        return "http://hub:8420"

    @property
    def OCI(self) -> str:
        return "https://hub:8443"

    @property
    def PRIVATE_OCI(self) -> str:
        return "https://192.168.50.11:8443"

    @property
    def PUBLICATION_INPUTS(self) -> str:
        return f"/run/aos-host-store/{self.PUBLICATION_INPUTS_BASENAME}"

    @property
    def LAYOUT(self) -> str:
        return f"{self.PUBLICATION_INPUTS}/oci-layout"

    @property
    def DELIVERY_LAYOUT(self) -> str:
        return "/var/tmp/container-delivery-layout"

    def hub_command(self, subcommand: str, token: str, mutation: str = "") -> str:
        suffix = f" {mutation}" if mutation else ""
        return (
            f"{self.AOS} --json --progress off --color never hub {subcommand} "
            f"--hub {shlex.quote(self.HUB)} --token {shlex.quote(token)}{suffix}"
        )

    def reviewed(
        self,
        machine,
        label: str,
        action_path: str,
        plan_args: str,
        token: str,
        apply_args: str = "",
        timeout: int = 180,
    ):
        planned = json.loads(
            machine.succeed(
                self.hub_command(
                    f"{action_path} plan {plan_args}",
                    token,
                    f"--idempotency-key {shlex.quote(label + '-plan')}",
                ),
                timeout=timeout,
            )
        )
        plan = planned["data"]["plan"]
        assert plan["effects"], plan
        apply_flags = [
            "--plan-id",
            shlex.quote(plan["plan_id"]),
            "--confirm-hash",
            shlex.quote(plan["confirmation_hash"]),
            "--yes --idempotency-key",
            shlex.quote(label + "-apply"),
        ]
        if apply_args:
            apply_flags.append(apply_args)
        return json.loads(
            machine.succeed(
                self.hub_command(
                    f"{action_path} apply",
                    token,
                    " ".join(apply_flags),
                ),
                timeout=timeout,
            )
        )

    def reviewed_control(
        self,
        machine,
        label: str,
        plan_command: str,
        apply_command: str,
        token: str,
        timeout: int = 180,
    ):
        planned = json.loads(
            machine.succeed(
                self.hub_command(
                    plan_command,
                    token,
                    f"--idempotency-key {shlex.quote(label + '-plan')}",
                ),
                timeout=timeout,
            )
        )
        plan = planned["data"]["plan"]
        assert plan["effects"], plan
        return json.loads(
            machine.succeed(
                self.hub_command(
                    apply_command,
                    token,
                    " ".join(
                        [
                            "--plan-id",
                            shlex.quote(plan["plan_id"]),
                            "--confirm-hash",
                            shlex.quote(plan["confirmation_hash"]),
                            "--yes --idempotency-key",
                            shlex.quote(label + "-apply"),
                        ]
                    ),
                ),
                timeout=timeout,
            )
        )

    def browser_session_token(self) -> str:
        token = self.hub.succeed(
            textwrap.dedent(
                f"""
            set -eu
            headers=/tmp/hub-oci-login.headers
            page=/tmp/hub-oci-console.html
            {self.CURL} -sS -D "$headers" -o /dev/null -X POST \\
              --data-urlencode 'email=fleet-root@example.test' \\
              --data-urlencode 'password=fleet-root-password' \\
              {self.HUB}/login/password
            cookie=$(sed -n 's/^set-cookie: \\([^;]*\\).*/\\1/ip' "$headers" | head -n1)
            test -n "$cookie"
            {self.CURL} -sS -H "Cookie: $cookie" {self.HUB}/-/instance > "$page"
            csrf=$(sed -n 's/.*name="aos-session-csrf" content="\\([^"]*\\)".*/\\1/p' "$page" | head -n1)
            test -n "$csrf"
            {self.CURL} -fsS -X POST \\
              -H "Cookie: $cookie" \\
              -H 'Origin: {self.HUB}' \\
              -H "x-aos-csrf: $csrf" \\
              -H 'x-aos-console-route: /-/instance' \\
              {self.HUB}/-/auth/session-token | {self.JQ} -er .accessToken
        """
            ),
            timeout=120,
        ).strip()
        assert token.startswith("ey"), "browser session did not mint a JWT"
        return token

    def http_status(self, machine, url: str, accept: str = "text/html") -> str:
        return machine.succeed(
            f"{self.CURL} -sS -o /dev/null -w '%{{http_code}}' "
            f"-H {shlex.quote('Accept: ' + accept)} {shlex.quote(url)}"
        ).strip()

    def repository_token(
        self, machine, origin: str, service: str, repository: str, actions: str, secret=None
    ) -> str:
        authorization = ""
        if secret is not None:
            authorization = f"-u qualification:{shlex.quote(secret)} "
        query = f"service={service}&scope=repository:{repository}:{actions}"
        response = machine.succeed(
            f"{self.CURL} -fsS {authorization}{shlex.quote(origin + '/v2/token?' + query)}"
        )
        return json.loads(response)["token"]
