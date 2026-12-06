# Contributing to Foundry

Thanks for your interest! This repository is a **reference design** with reference code: documentation, architecture figures, offline-tested code and evaluation methodology for an agentic parser and detection factory with verifiable lineage on Google Cloud.

## Ways to contribute
- **Corrections:** a Google Cloud API, SQL/GQL syntax or limit has changed? Open an issue with the official doc link.
- **Code:** run `make test` before opening a pull request, and keep `ruff check` clean. Synthetic data only.
- **Diagrams:** figures are editable draw.io files in `docs/diagrams/*.drawio` (open in [draw.io](https://app.diagrams.net) or the desktop app). Please re-export the `.svg` and `.png` alongside your change.
- **Evaluation ideas:** new scenarios, metrics or baselines are very welcome. Describe the ground truth and how you'd score it.

## Ground rules
1. Synthetic data only: never include real logs, customer data, credentials or personal data.
2. Keep it vendor-neutral: no product comparisons or claims about third parties.
3. Label Preview features as Preview, and cite official documentation for any API behaviour.
4. Sign off your commits (`git commit -s`) per the [Developer Certificate of Origin](https://developercertificate.org/).

By contributing you agree that your contributions are licensed under the Apache License 2.0.
