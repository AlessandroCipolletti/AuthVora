# ADR 0009: No UI and no hosted control plane

## Status

Accepted. Date: 2026-12-12.

## Context

Login pages, component kits, and a hosted AuthVora cloud look helpful and then become a product the SDK must operate. Payvora and Filevora stay libraries the host runs. AuthVora follows that rule, and the rule is permanent for the control plane, not a v1 delay.

## Decision

1. AuthVora does not ship login, signup, or profile pages.
2. AuthVora does not ship React, Vue, or other UI components.
3. `hostedControlPlane` is **unsupported**. There is no AuthVora account, telemetry endpoint, or required cloud. Calls that would imply an AuthVora cloud stay unsupported in the capability manifest.
4. The host owns every screen. AuthVora exposes HTTP and in-process APIs, discovery (`GET /v1/login-methods`), and error codes so the host can build those screens.
5. Examples show how to mount the handler. They are not a UI kit.
6. A future hosted product, if one is ever built, is a different project. It is not a feature flag in this package.

## Consequences

- Agents stop when asked to add a login UI or a hosted control plane to this repository. See [docs/limitations.md](../docs/limitations.md).
- `capabilities.json` must not list UI or hosted control plane as tested or available.
