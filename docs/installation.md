# Installation

Deploy the project at `/opt/bootguard`, install Python requirements and Node dependencies, create a known-good baseline with `sudo python3 src/boot_baseline_new.py`, then enable `bootguard.service`, `bootguard-refresh.path`, and `bootguard-refresh.timer`. Run the API locally with `node api/server.js`; configure the dashboard with `VITE_BOOTGUARD_API=http://127.0.0.1:8080/api`.

For an old flat baseline, explicitly migrate it with `sudo python3 src/boot_baseline_new.py --migrate-legacy PATH`; regeneration is preferable.
