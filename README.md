# OCI Free ARM Sniper (Telegram + Private Repo Edition)

Modified version of [oracle_sniper](https://github.com/MuhammadAhmadRaza087/oracle_sniper) using **Telegram** (`TG_BOT_TOKEN` + `TG_CHAT_ID`) instead of Gmail/SMTP, configured safely for a **private GitHub repository**.

## Private Repo Minute Budget (Important)
Private GitHub repositories get **2,000 free Actions minutes/month**.
- Default schedule: `cron: "0 * * * *"` (hourly) + `RUN_MINUTES=1` (~1.5 min/run × 24/day ≈ **1,080 min/month**), staying well under 2,000 min/month.

## Setup (Using a Single `ENV_FILE` Secret — Recommended)
Keep `.env` out of Git (never commit private keys to git history, even in a private repo!).
1. Push `github-sniper/` to your **private** GitHub repository.
2. In GitHub: **Settings → Secrets and variables → Actions → New repository secret**, create **one** secret named `ENV_FILE` containing your variables:
```dotenv
OCI_USER_OCID=ocid1.user.oc1..xxxx
OCI_TENANCY_OCID=ocid1.tenancy.oc1..xxxx
OCI_FINGERPRINT=aa:bb:cc:...
OCI_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"
SSH_PUBLIC_KEY="ssh-ed25519 AAAA..."
TG_BOT_TOKEN=123456:ABC...
TG_CHAT_ID=2045487253
OCI_REGION=ap-hyderabad-1
OCI_SUBNET_OCID=ocid1.subnet.oc1..xxxx
OCI_IMAGE_OCID=ocid1.image.oc1..xxxx
OCI_AVAILABILITY_DOMAIN=TbQu:AP-HYDERABAD-1-AD-1
SHAPE_CONFIGS=2:12,1:6
```
*(Or add each key individually as separate GitHub Secrets.)*
3. Go to **Actions → OCI A1 Sniper → Run workflow** to test it!
# sniper
# sniper
