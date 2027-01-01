# Policy for the registration service. It can create userpass users and give them only the
# blockchain_user policy. Change both values if your user policy has another name.
#
# Do not add identity/* paths here. A token that can write entities or entity aliases can move
# another user's login, or its name, onto one it controls and then sign with that user's keys.
# Vault does not need them: it creates the entity and alias on the user's first login.
#
# There are no rules for creating or importing wallets: users create their own after they log in.
# A token that can import a mnemonic under a name a user registers later knows that user's seed.
path "auth/userpass/users/*" {
    capabilities = [ "create" ]
    allowed_parameters = {
        "*"              = []
        "token_policies" = [ "blockchain_user" ]
        "policies"       = [ "blockchain_user" ]
    }
}

path "blockchain/wallets/" {
    capabilities = [ "list" ]
}

path "blockchain/accounts/" {
    capabilities = [ "list" ]
}
