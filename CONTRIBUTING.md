# Contributing

Thanks for your interest! CyberHomeGuard is a small hobby project for home networks; issues and pull requests are welcome.

- **No dependencies.** The project only uses the Python standard library (3.11+) and plain JavaScript. Please keep it that way.
- **Tests.** Run `python3 -m unittest` before sending a change; add a test for new behaviour. The tests need no network.
- **Translations.** Every text shown to users lives in `cyberhomeguard/i18n/{en,de,pl}.json`. Add new keys to all three
  files with the same placeholders. Corrections by native speakers, especially for Polish, are very welcome.
- **Privacy first.** Never store payload, passwords or parameters. New content analysis must stay opt-in per device category.
- **Untrusted input.** Names and domains come from foreign devices: in the web interface they only go through `textContent`.
- **Style.** Short functions, comments explain *why*. Line length up to 120.

Please do not open public issues for security problems, see [SECURITY.md](SECURITY.md).
