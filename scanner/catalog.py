from scanner.models import CheckInfo

CHECKS = {
    "SG-001": CheckInfo(
        title="Security group allows inbound traffic from the internet (0.0.0.0/0 or ::/0)",
        cis_id="TBD",
        risk=(
            "Leaving ports open to the public lets attackers and automated bots reach your "
            "servers directly. On admin or database ports they can guess passwords, steal "
            "sensitive data, or take systems offline; any other exposed service also becomes "
            "reachable by anyone."
        ),
        remediation=(
            "Remove the inbound rule that allows 0.0.0.0/0 or ::/0. For admin access (SSH, RDP), "
            "restrict the source to a specific trusted IP (x.x.x.x/32). For databases, allow only "
            "the security group of the application that needs access. If public access is "
            "intended (e.g. a web server on port 443), keep the rule and document why."
        ),
    ),
}