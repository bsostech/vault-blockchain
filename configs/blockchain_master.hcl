# Policy for the registration service. It can create userpass users whose names start with u-,
# and give them only the blockchain_user policy. Change both values if your user policy has
# another name.
#
# The u- prefix keeps the registration service away from keys that do not belong to a user it
# registered. A user's keys are stored under their userpass username, so a token that could
# register any name could register the name of a service wallet (for example treasury) and use
# its keys. Do not give names starting with u- to wallets or accounts that no user owns.
#
# Do not add identity/* paths here. A token that can write entities or entity aliases can move
# another user's login, or its name, onto one it controls and then sign with that user's keys.
# Vault does not need them: it creates the entity and alias on the user's first login.
#
# There is no rule for creating wallets. Vault policies cannot grant wallets/u-<name>/create
# without also granting every other path under wallets/u-<name>/, signing included, so users
# create their own wallets after they log in.
path "auth/userpass/users/u-*" {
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
