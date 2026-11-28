# oversight

Health and security monitoring for a small fleet of self-hosted Linux machines, with a Rust agent,
a command line client and (later) a Flutter app for Linux and Android.

Agents on each host collect events from webhooks, logs, command output and probes, convert them to
one internal event format and store them. Publicly reachable hosts act as **hubs** that replicate
with each other and serve the whole fleet; hosts behind NAT run as **edges** that push their events
to both hubs. Clients connect to the hubs directly over mTLS, with no third-party relay.

**Status:** early development. See [docs/design.md](docs/design.md) for the design and the v1
milestones.

## License

[MIT](LICENSE)
