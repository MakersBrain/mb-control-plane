# Generation digest preimages

This document is the byte-level compatibility specification for the three
generation digest families. A digest is rendered as lowercase
`sha256:<64 hexadecimal digits>`. There is no Unicode, newline, path, JSON, or
platform normalization: every text field is UTF-8 encoded exactly as supplied.

All routes are ordered by the unsigned 16-byte RFC 4122 UUID representation of
`workshop_id`, strictly ascending with no duplicates. UUIDs enter the preimage
as those 16 network-order bytes. `projection_generation` enters as one signed
64-bit two's-complement integer in big-endian order. A required text field is
framed as its byte length encoded as an unsigned 32-bit big-endian integer,
followed by its UTF-8 bytes. No delimiter follows a field.

## Startup generation v1

Version/domain tag: `mb-startup-route-generation-v1` followed by one NUL byte.

For each route append, in order:

1. `workshop_id` UUID bytes;
2. `projection_generation` as `i64` big-endian;
3. framed `projection_digest`;
4. framed `disposition` (`present` or `absent`);
5. framed `action` (`render` or `remove-absent`);
6. framed `rendered_digest`.

`route_count`, `present_route_count`, effect-run identity, generation name,
selector state, and rendered route bytes do not enter the preimage. Rendered
bytes are nevertheless fixed in the fixture because `rendered_digest` must be
the SHA-256 of those exact bytes.

## Route-set publication v1

Version/domain tag: `mb-route-set-publication-v1` followed by one NUL byte.

For each route append, in order:

1. `workshop_id` UUID bytes;
2. `projection_generation` as `i64` big-endian;
3. framed `projection_digest`;
4. framed `disposition` (`present` or `absent`);
5. optional `applied_rendered_digest`: framed normally when present, otherwise
   the four-byte signed big-endian sentinel `-1` (`ff ff ff ff`);
6. framed `rendered_digest`.

`route_count`, `present_route_count`, publication identity/kind, generation
name, and selector identity do not enter the preimage. Rendered bytes are fixed
only to authenticate each `rendered_digest`.

## Release route overlay v1

Version/domain tag: `mb-release-route-overlay-v1` followed by one NUL byte.

For each route append, in order:

1. `workshop_id` UUID bytes;
2. `projection_generation` as `i64` big-endian;
3. framed `projection_digest`;
4. framed `applied_rendered_digest`;
5. framed `rendered_digest`.

`route_count`, fleet/release/driver identity, overlay kind, generation name,
and selector identity do not enter the preimage. Rendered bytes are fixed only
to authenticate each `rendered_digest`.

## Bounds and rejection

All families reject zero routes, duplicate workshop UUIDs, and descending
workshop UUID order. Text lengths must fit `u32`; generation values must fit
signed `i64`. Fixture verification also rejects mismatched route counts,
present-route counts, rendered byte digests, preimage bytes, specification
versions, and expected digests.
