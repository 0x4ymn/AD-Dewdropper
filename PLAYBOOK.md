# Playbook

## Roles (adapt to team size)
- **Ops / SLA** owns the vulnbox: backups, hardening, monitor, firewall, every deploy. Nobody else restarts services.
- **Traffic** runs capture, watches `flag_watch` and `pcap_search`, turns attacks seen into filter rules and into hints for the others.
- **Service owners** (one per service): read the code, find bugs, write the patch AND the exploit for the same bug.
- **Farm** keeps `runner.py` / `submitter.py` alive, watches `--stats`, tells owners which exploits stopped working.

## Before the network opens (services are up, no attacks yet)
1. `defense/backup.sh save`, then copy the service sources to every laptop.
2. `sudo -E defense/harden.sh`, `harden_docker.sh`, `harden_db.sh`; then `harden.sh --apply` and `passwd`.
3. `defense/code_scan.py $SERVICE_DIRS --min med` and split the services between owners.
4. Start `defense/monitor.py` with one functional check per service, `pcap_capture.sh`, `flag_watch.sh`.
5. Fill `config.env`, generate `offense/teams.txt`, start `submitter.py` and `runner.py` (empty is fine).
6. Record what normal checker traffic looks like for each service while nobody is attacking yet.

## Every tick
- Scoreboard: is every service still OK for us? If not, that outranks everything else.
- `python3 offense/submitter.py --stats`: an exploit whose accepted count stops growing has been patched by others.
- `defense/pcap_search.py pcaps/*.pcap --flag-out --show`: new request shape that ends in a flag = a bug to patch and an exploit to write.

## Patching
- Read the source first; it is faster than probing.
- Fix the input check, not the feature. Removing functionality loses SLA.
- Deploy only through `defense/deploy_patch.sh`, then watch one full tick on the scoreboard.
- If SLA drops after a patch and the cause is not obvious in two minutes: `backup.sh restore`, think again.

## Filtering (when a patch is not ready yet)
- `filter_proxy.py --dry-run` first; switch to blocking only when the log shows no checker hits.
- Rules match attack content, never a team's address. Remove the rule once the real patch is in.

## Exploits
- Test on your own box first: `runner.py --test $VULNBOX_IP --only <name>`.
- Use flag ids when the event gives them; do not enumerate.
- Read only. One attempt per target per tick.

## When things go wrong
- Service down: restart, check logs, restore the last backup. In that order, within one tick.
- Locked out by the firewall: it reverts by itself after 60 s unless confirmed.
- Disk full: pcaps and logs. `monitor.py --disk /` warns at 90%.
