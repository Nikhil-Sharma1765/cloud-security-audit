import json, argparse, sys
from pathlib import Path

def load_config(path):
    with open(path) as f:
        return json.load(f)

def check_public_s3(buckets):
    issues = []
    for b in buckets:
        if b.get("public", False):
            issues.append({"type":"S3Public","bucket":b["name"],"severity":"HIGH","msg":"Bucket is public"})
    return issues

def check_sg_open(sgs):
    issues = []
    for sg in sgs:
        for rule in sg.get("ingress", []):
            cidr = rule.get("cidr")
            port = rule.get("port")
            if cidr == "0.0.0.0/0" and port in (22, 3389):
                issues.append({"type":"SGOpen","sg":sg["name"],"port":port,"severity":"HIGH","msg":"Open to world"})
    return issues

def check_root_mfa(root):
    issues = []
    if not root.get("mfa_enabled", False):
        issues.append({"type":"RootMFA","severity":"CRITICAL","msg":"Root MFA disabled"})
    return issues

def check_password_policy(policy):
    issues = []
    if not policy:
        issues.append({"type":"PasswordPolicy","severity":"MEDIUM","msg":"No password policy"})
    return issues

def main(config_path, out_path):
    cfg = load_config(config_path)
    findings = []
    findings += check_public_s3(cfg.get("s3_buckets", []))
    findings += check_sg_open(cfg.get("security_groups", []))
    findings += check_root_mfa(cfg.get("root_account", {}))
    findings += check_password_policy(cfg.get("iam_password_policy"))

    out = Path(out_path)
    out.write_text(json.dumps(findings, indent=2))
    print(f"Wrote {len(findings)} findings to {out}")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--out", default="findings.json")
    args = ap.parse_args()
    main(args.config, args.out)
