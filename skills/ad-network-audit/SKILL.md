---
name: ad-network-audit
description: Authorized audit of Active Directory and internal network segmentation (read-only inventory).
phase: testing
---
Preconditions: explicit authorization for internal/AD testing, approved identities, and in-scope hosts. This is deny-by-default: without positive internal scope, do nothing.

Procedure:
1. Inventory exposed services: SMB, LDAP, Kerberos, RDP, DNS, and management interfaces, using approved credentials only.
2. Review segmentation: which segments can reach sensitive services; record reachable/not-reachable with evidence.
3. AD hygiene (read-only): delegation, privileged group membership, password policy, and obvious misconfigurations visible to an authorized account.
4. Record concrete, least-privilege impact; do not pivot, relay, or crack credentials in the autonomous profile.

Never perform credential relay, Kerberoasting cracking, lateral movement or any state change without a separate, explicit operator plan. Inventory and misconfiguration evidence only.
