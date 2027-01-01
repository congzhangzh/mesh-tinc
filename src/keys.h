#ifndef TINC_KEYS_H
#define TINC_KEYS_H

#include "rsa.h"
#include "ecdsa.h"
#include "splay_tree.h"

extern bool disable_old_keys(const char *filename, const char *what);

extern ecdsa_t *read_ecdsa_private_key(splay_tree_t *config_tree, char **keyfile) ATTR_MALLOC ATTR_DEALLOCATOR(ecdsa_free);
/* After read_ecdsa_private_key() failed: is there simply no key (true), or one that cannot be used? */
extern bool ecdsa_private_key_missing(splay_tree_t *config_tree);
/* After read_ecdsa_private_key() failed: does tincd refuse to start, even with an RSA key? */
extern bool ecdsa_private_key_required(splay_tree_t *config_tree);
extern ecdsa_t *read_ecdsa_public_key(splay_tree_t **config_tree, const char *name) ATTR_MALLOC ATTR_DEALLOCATOR(ecdsa_free);

#ifndef DISABLE_LEGACY
extern rsa_t *read_rsa_private_key(splay_tree_t *config, char **keyfile) ATTR_MALLOC ATTR_DEALLOCATOR(rsa_free);
extern rsa_t *read_rsa_public_key(splay_tree_t *config_tree, const char *name) ATTR_MALLOC ATTR_DEALLOCATOR(rsa_free);
#endif

#endif // TINC_KEYS_H
