path "identity/lookup/entity" {
    capabilities = [ "create", "read", "update" ]
}

path "blockchain/wallets/{{identity.entity.name}}/*" {
    capabilities = [ "create", "read", "update", "list" ]
}

path "blockchain/accounts/{{identity.entity.name}}/*" {
    capabilities = [ "create", "read", "update", "list" ]
}


# The rules above also grant sign-hash, which signs any 32-byte hash (transaction hashes included)
# without Vault seeing the content. To withhold it, uncomment these rules. They are more specific
# than the rules above, so they win. Keep {{identity.entity.name}}: a rule written with + in its
# place is less specific than the rules above and does not deny anything.
#
# path "blockchain/wallets/{{identity.entity.name}}/accounts/+/sign-hash" {
#     capabilities = [ "deny" ]
# }
#
# path "blockchain/accounts/{{identity.entity.name}}/sign-hash" {
#     capabilities = [ "deny" ]
# }
