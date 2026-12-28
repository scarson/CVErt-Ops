# Deployment sizes are sizes of machines

> **Date:** 2026-12-28
> **Branch:** `claude/deployment-sizes`

`docs/deployment/production.md` added up the containers' figures, to 2.5 and 5 cores, which no machine has. It names a machine for each team size: 2 cores and 2 GB, and 4 cores and 4 GB. The limits of the production overlay are listed apart, as ceilings.

- **Upgrades fit the small machine.** Compose builds the image on the server. Limited to two cores, the web build peaked at 471 MB of anonymous memory and a Go build without a cache at 465 MB.
- **AWS sizes** are from its instance type pages: t3.small has 2 vCPU and 2 GiB, c7i.xlarge has 4 vCPU and 8 GiB.
