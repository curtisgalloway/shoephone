<!--
SPDX-FileCopyrightText: 2026 Curtis Galloway
SPDX-License-Identifier: Apache-2.0
-->

# Test fixtures

**Never copy any of these files into a real state directory.** The private
halves of the keys in them are public: one is in `../devices_0_5.rs`. A daemon
that trusted such a device would accept approvals from anyone who has read this
repository.

The attestation certificates in `devices-0.5.5-certificates.json` are made up
and throwaway. Their private keys were deleted when they were made.
