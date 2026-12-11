# GCC Dubai 2026: passive-only kit

**If the captain gets clearance from the technical team before admission, copy only this directory to the competition workstation. Do not deploy the repository or run its original startup scripts.** This is not organizer approval. The attached English GCC rules and later official clarifications govern.

This directory contains only this guide and a local snapshot reader. The reader needs Python 3 and no root, package installs, network access, or accounts. It reports uptime, memory, load and disk from the host where it runs. It does not capture packets or read logs, flags, or credentials. The optional audit modes read only an explicitly supplied local text file and never echo its contents. The repo's full kit, including `lm9edem up`, `tools/deploy.sh`, filters and firewall scripts, is out of scope for this profile.

After organizers allow access, take an optional point-in-time snapshot on a host where you are authorized to work:

    python3 snapshot.py

## Service hardening and firewall review

- Run `python3 snapshot.py --config OWN_TEAM_CONFIG_COPY` for a short, read-only list of settings to double-check, such as debug mode and excessive container privileges. Use a sanitized copy. Matches are review hints, not automatic patch instructions or a promise the config is safe.
- Run `python3 snapshot.py --firewall-export AUTHORIZED_EXPORT.txt` **only if the technical team supplies or approves that local export**. It summarizes visible default policies and lines that mention drops/rejects without revealing the original text. The helper never queries or modifies the firewall. If a policy looks wrong, report it to the technical team; do not apply, flush, or bypass rules.
- Harden the actual service: validate its expected input format, enforce authorization server-side, remove unsafe defaults in the service code, and fix vulnerable dependencies where allowed. Review one change at a time. Check normal behavior before and after; keep the service data, checker access, and organizer-owned settings intact.

A healthy snapshot is not the official checker or SLA result. Check ordinary service behavior and preservation of existing data after each functional patch. For service review, only inspect local copies of your own team's service source and use the organizer-approved patch and restart process. Do not modify organizer accounts, network settings or logging/monitoring; do not install inbound filters. This profile intentionally does not include any runner, flag submission, proxy, deployment command, or packet capture.

## Before playing

- Ask the technical team whether prewritten tooling and this exact two-file directory are permitted. If there is no clear answer, do not use it.
- Use only the organizer-announced phase times and access. No SSH during familiarization; use only your allotted access in preparation. Stop competition work during technical pauses or if screen streaming fails, and follow the technical team's directions before resuming.
- From admission until the event ends, do not use external compute or contact people outside the team for help. The only permitted AI is Google Search AI Mode while signed out, subject to the PDF; no agents, MCP, local models, or signed-in external services. Do not bypass the organizers' internet controls.
- Relevant GCC PDF clauses: §§2.3–2.5, 3.6–3.8, 6.1–6.3, 7.3–7.5, 8.1–8.4, 8.9–8.13, 9.10–9.11 and Appendix 2.
