"""Check the decoded generated.rego files from ACI and AKS artifact generation."""
import argparse
import json
from pathlib import Path


def check_policy(path):
    policy = path.read_text()
    containers, _ = json.JSONDecoder().raw_decode(policy.split("containers :=", 1)[1].lstrip())
    operator, = [container for container in containers if container["name"] == "uid2-operator"]
    # confcom allows environment variables to be dropped. Java must still check them.
    command = operator["command"]
    if "-Duid2.enclaveImage=true" not in command[command.index("java") + 1:command.index("-jar")]:
        raise ValueError(f"{path}: missing enclave image flag")
    for setting in ("enclave_platform=azure-cc", "IDENTITY_SCOPE=UID2"):
        prefix = setting.split("=")[0] + "="
        rules = [(rule["strategy"], rule["pattern"]) for rule in operator["env_rules"]
                 if rule["pattern"].startswith(prefix)]
        if rules != [("string", setting)]:
            raise ValueError(f"{path}: expected a fixed rule for {setting}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policies", type=Path, nargs="+")
    for policy_path in parser.parse_args().policies:
        check_policy(policy_path)
