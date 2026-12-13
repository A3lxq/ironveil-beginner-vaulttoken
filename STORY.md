# Case File 2: VaultToken

FieldLink's trail led Wren Castellano one layer deeper, into the
internal tooling Ironveil's own staff use. VaultToken is the session
service behind every one of those tools: register, get a token, use
it. Nobody outside the company has ever seen it, which is exactly why
nobody outside the company has ever looked at it either.

The token itself gave away more than its designers meant to the moment
Wren registered an account and the service handed back something
that decrypted into two neat, independent sixteen-byte halves. No
signature across them. No chaining between them. Just two blocks,
each one meaning whatever its own sixteen bytes decrypt to, with
nothing tying either half to the other or to who asked for it.

Wren didn't need the key. They needed a username the service would
happily encrypt on request -- one that, as a plaintext block, meant
something else entirely once it ended up somewhere other than where
it started.
