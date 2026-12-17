#include <libsecret/secret.h>
#include <string.h>

static void opened(GObject *source, GAsyncResult *result, gpointer data)
{
    (void)source;
    *(GAsyncResult **)data = g_object_ref(result);
}

// libsecret 0.21.8's synchronous session setup unrefs an invalid object on OpenSession failure.
static SecretService *open_encrypted_session(void)
{
    g_autoptr(GMainContext) context = g_main_context_new();
    g_autoptr(GAsyncResult) result = NULL;
    g_main_context_push_thread_default(context);
    secret_service_open(SECRET_TYPE_SERVICE, NULL, SECRET_SERVICE_OPEN_SESSION, NULL, opened, &result);
    while (!result)
        g_main_context_iteration(context, TRUE);
    SecretService *service = secret_service_open_finish(result, NULL);
    g_main_context_pop_thread_default(context);
    return service;
}

// The session broker uses only the persistent default collection, never a prompt or a fallback.
int niti_wifi_secret(const char *profile, const char *input, size_t length,
                     char *output, size_t capacity, int (*authorize)(void *), void *context)
{
    g_autoptr(GError) error = NULL;
    g_autoptr(SecretService) service = open_encrypted_session();
    if (!service || g_strcmp0(secret_service_get_session_algorithms(service),
                              "dh-ietf1024-sha256-aes128-cbc-pkcs7") != 0)
        return -1;

    g_autoptr(SecretCollection) collection = secret_collection_for_alias_sync(
        service, "default", SECRET_COLLECTION_NONE, NULL, &error);
    if (!collection || secret_collection_get_locked(collection))
        return -1;
    g_autoptr(SecretCollection) session = secret_collection_for_alias_sync(
        service, "session", SECRET_COLLECTION_NONE, NULL, &error);
    if (error || (session && g_str_equal(g_dbus_proxy_get_object_path(G_DBUS_PROXY(collection)),
                                         g_dbus_proxy_get_object_path(G_DBUS_PROXY(session)))))
        return -1;

    g_autoptr(GHashTable) attrs = g_hash_table_new(g_str_hash, g_str_equal);
    g_hash_table_insert(attrs, "xdg:schema", "org.kde.niti.Secret");
    g_hash_table_insert(attrs, "application", "plasma-niti");
    g_hash_table_insert(attrs, "profile", (gpointer)profile);
    g_hash_table_insert(attrs, "key", "psk");
    g_autolist(SecretItem) matches = secret_collection_search_sync(
        collection, NULL, attrs, SECRET_SEARCH_ALL, NULL, &error);
    if (error || (matches && (matches->next || secret_item_get_locked(matches->data))))
        return -1;
    if (input) {
        g_autoptr(SecretValue) value = secret_value_new(input, length, "text/plain");
        if (!value || !authorize || !authorize(context))
            return -1;
        g_autoptr(SecretItem) item = secret_item_create_sync(
            collection, NULL, attrs, "Niti Wi-Fi", value, SECRET_ITEM_CREATE_REPLACE, NULL, &error);
        return item ? 0 : -1;
    }
    if (!matches || !secret_item_load_secret_sync(matches->data, NULL, &error))
        return -1;
    g_autoptr(SecretValue) value = secret_item_get_secret(matches->data);
    if (!value || g_strcmp0(secret_value_get_content_type(value), "text/plain") != 0)
        return -1;
    gsize size = 0;
    const char *bytes = secret_value_get(value, &size);
    if (!bytes || size == 0 || size > capacity)
        return -1;
    memcpy(output, bytes, size);
    return (int)size;
}
