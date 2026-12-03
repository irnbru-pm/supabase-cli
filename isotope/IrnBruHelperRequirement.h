#pragma once
#include <xpc/xpc.h>

// Install before activation. The shipping helper signs get-task-allow as a Boolean false.
static inline int irnbru_require_helper(xpc_connection_t connection) {
    xpc_object_t select = xpc_array_create_empty();
    xpc_array_set_int64(select, XPC_ARRAY_APPEND, 1); // Select entitlement key.
    xpc_array_set_string(select, XPC_ARRAY_APPEND, "com.apple.security.get-task-allow");
    xpc_object_t match = xpc_array_create_empty();
    xpc_array_set_int64(match, XPC_ARRAY_APPEND, 5); // Match Boolean value.
    xpc_array_set_bool(match, XPC_ARRAY_APPEND, false);
    const xpc_object_t operations[] = { select, match };
    xpc_object_t query = xpc_array_create(operations, 2);
    xpc_object_t entitlements = xpc_dictionary_create_empty();
    xpc_dictionary_set_value(entitlements, "$query", query);

    xpc_object_t identity = xpc_dictionary_create_empty();
    xpc_dictionary_set_int64(identity, "validation-category", 6); // Developer ID.
    xpc_dictionary_set_string(identity, "team-identifier", "ZU76A67LGU");
    xpc_dictionary_set_string(identity, "signing-identifier", "dev.mxcl.irnbru.helper");
    xpc_dictionary_set_value(identity, "entitlements", entitlements);
    int status = xpc_connection_set_peer_lightweight_code_requirement(connection, identity);
#if !__has_feature(objc_arc)
    xpc_release(identity);
    xpc_release(entitlements);
    xpc_release(query);
    xpc_release(match);
    xpc_release(select);
#endif
    return status;
}
