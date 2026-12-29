# Replace <userpass_accessor> with your userpass mount accessor from `vault auth list`, for example
# auth_userpass_1a2b3c4d. The rules bind each user to their userpass username, which only the
# holder of the password can log in as. Do not use {{identity.entity.name}}: entity names can be
# changed by any token that can write identity/entity. Users registered by the master token
# have names starting with u-, so their keys are under wallets/u-<name>/ and accounts/u-<name>/.

path "identity/lookup/entity" {
    capabilities = [ "create", "read", "update" ]
}

path "blockchain/wallets/{{identity.entity.aliases.<userpass_accessor>.name}}/*" {
    capabilities = [ "create", "read", "update", "list" ]
}

path "blockchain/accounts/{{identity.entity.aliases.<userpass_accessor>.name}}/*" {
    capabilities = [ "create", "read", "update", "list" ]
}


# The rules above also grant sign and sign-hash, which can sign anything the account can sign,
# transaction hashes and EIP-712 digests included. sign-hash takes the 32-byte hash itself; sign
# takes the content and signs its Keccak-256 with no prefix, which is how transaction and EIP-712
# hashes are formed, and Vault does not check what that content is. To withhold arbitrary signing,
# uncomment the rules for both. Denying sign-hash alone is not enough. They are more specific than
# the rules above, so they win. Keep the templated name: a rule written with + in its place is
# less specific than the rules above and does not deny anything.
#
# path "blockchain/wallets/{{identity.entity.aliases.<userpass_accessor>.name}}/accounts/+/sign" {
#     capabilities = [ "deny" ]
# }
#
# path "blockchain/wallets/{{identity.entity.aliases.<userpass_accessor>.name}}/accounts/+/sign-hash" {
#     capabilities = [ "deny" ]
# }
#
# path "blockchain/accounts/{{identity.entity.aliases.<userpass_accessor>.name}}/sign" {
#     capabilities = [ "deny" ]
# }
#
# path "blockchain/accounts/{{identity.entity.aliases.<userpass_accessor>.name}}/sign-hash" {
#     capabilities = [ "deny" ]
# }
