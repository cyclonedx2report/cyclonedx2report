# cyclonedx2report

![PyPI - Version](https://img.shields.io/pypi/v/cyclonedx2report) ![License](https://img.shields.io/pypi/l/cyclonedx2report) ![Python Version](https://img.shields.io/pypi/pyversions/cyclonedx2report) [![PyPI Downloads](https://static.pepy.tech/personalized-badge/cyclonedx2report?period=total&units=INTERNATIONAL_SYSTEM&left_color=GREY&right_color=MAGENTA&left_text=total+downloads)](https://pepy.tech/projects/cyclonedx2report) [![PyPI Downloads](https://static.pepy.tech/personalized-badge/cyclonedx2report?period=monthly&units=INTERNATIONAL_SYSTEM&left_color=GREY&right_color=ORANGE&left_text=last+month+downloads)](https://pepy.tech/projects/cyclonedx2report) [![Snyk Vulnerabilities for GitHub Repo](https://snyk.io/test/github/gorkalertxundi/cyclonedx2report/badge.svg)](https://snyk.io/test/github/gorkalertxundi/cyclonedx2report)

`cyclonedx2report` is a Python CLI that converts a CycloneDX JSON SBOM into an interactive HTML report. It is the core used on [cyclonedx2report.github.io](https://cyclonedx2report.github.io/).

## Features

- Converts CycloneDX JSON into self-contained report HTML
- Embeds SBOM payload into URL hash (`#pako`) for offline usage
- Copies required runtime asset (`report-core.js`) next to generated report
- Supports report title and template selection

## Installation

Install from PyPI:

```bash
pip install cyclonedx2report
```

Install from source (editable):

```bash
pip install -e .
```

## CLI Usage

```bash
cyclonedx2report INPUT_JSON [-o OUTPUT_HTML] [--title TITLE] [--template {main,light}]
```

Examples:

```bash
cyclonedx2report cyclonedx-example.json
cyclonedx2report cyclonedx-example.json -o report.generated.html --title "My SBOM" --template light
```

## Development

Create distributions locally:

```bash
python -m pip install --upgrade build twine
python -m build
python -m twine check dist/*
```

Upload manually (optional):

```bash
python -m twine upload dist/*
```

## Publishing From GitHub Actions

This repository includes:

- `.github/workflows/ci.yml` for CI checks on PR/push
- `.github/workflows/publish.yml` for trusted publishing to PyPI on GitHub Release

### One-time setup

1. Create a PyPI project named `cyclonedx2report` (or rename `project.name` if needed).
2. In PyPI, configure Trusted Publisher for this GitHub repository and workflow `.github/workflows/publish.yml`.
3. In GitHub, create an environment named `pypi` (optional but recommended) and allow deployment.

### Release flow

1. Bump version in `pyproject.toml`.
2. Push changes to GitHub.
3. Create a GitHub Release (tag like `v0.1.1`).
4. `publish.yml` builds and uploads package to PyPI.

## License

MIT
