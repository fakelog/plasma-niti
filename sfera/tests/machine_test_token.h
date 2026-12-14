#pragma once

#include "machine_test_keys.h"
#include "machine_pkcs11.h"
#include <cstring>

namespace {
class TestToken {
public:
    inline static bool available = true;
    inline static bool duplicate = false;
    inline static bool extractable = false;

    static QByteArray certificate()
    {
        static const auto der = provider.generate(true);
        return der;
    }

    static CK_FUNCTION_LIST_PTR module()
    {
        static CK_FUNCTION_LIST api{};
        api.C_GetSlotList = [](CK_BBOOL, CK_SLOT_ID_PTR list, CK_ULONG_PTR count) -> CK_RV {
            if (list && !*count)
                return CKR_BUFFER_TOO_SMALL;
            if (list)
                *list = 0;
            *count = 1;
            return CKR_OK;
        };
        api.C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO_PTR info) -> CK_RV {
            std::memcpy(info->serialNumber, "SFERA-TEST-00001", 16);
            info->flags = CKF_TOKEN_INITIALIZED;
            return CKR_OK;
        };
        api.C_OpenSession = [](CK_SLOT_ID, CK_FLAGS flags, CK_VOID_PTR, CK_NOTIFY,
                               CK_SESSION_HANDLE_PTR session) -> CK_RV {
            if (flags != CKF_SERIAL_SESSION)
                return CKR_ARGUMENTS_BAD;
            *session = 1;
            return CKR_OK;
        };
        api.C_CloseSession = [](CK_SESSION_HANDLE) -> CK_RV {
            key.reset();
            return CKR_OK;
        };
        api.C_FindObjectsInit = [](CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR query, CK_ULONG count) -> CK_RV {
            const CK_OBJECT_CLASS type = CKO_PRIVATE_KEY;
            if (count != 2 || query[0].type != CKA_CLASS || query[0].ulValueLen != sizeof(type)
                || std::memcmp(query[0].pValue, &type, sizeof(type)) || query[1].type != CKA_ID)
                return CKR_ARGUMENTS_BAD;
            remaining = 0;
            if (available && query[1].ulValueLen == 1 && *static_cast<CK_BYTE_PTR>(query[1].pValue) == 1) {
                if (provider.resolve(SferaCertificate::credentialId(certificate()), key) != SferaMachineKeys::Error::None)
                    return CKR_DEVICE_ERROR;
                remaining = duplicate ? 2 : 1;
            }
            return CKR_OK;
        };
        api.C_FindObjects = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR object, CK_ULONG limit,
                               CK_ULONG_PTR count) -> CK_RV {
            *count = remaining && limit ? 1 : 0;
            if (*count)
                *object = remaining--;
            return CKR_OK;
        };
        api.C_FindObjectsFinal = [](CK_SESSION_HANDLE) -> CK_RV { return CKR_OK; };
        api.C_GetAttributeValue = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR attrs,
                                     CK_ULONG count) -> CK_RV {
            for (CK_ULONG i = 0; i < count; ++i) {
                auto &attr = attrs[i];
                QByteArray value;
                switch (attr.type) {
                case CKA_KEY_TYPE: {
                    CK_KEY_TYPE type = CKK_RSA;
                    value = QByteArray(reinterpret_cast<const char *>(&type), sizeof(type));
                    break;
                }
                case CKA_SENSITIVE:
                case CKA_SIGN: value = QByteArray(1, CK_TRUE); break;
                case CKA_EXTRACTABLE: value = QByteArray(1, extractable ? CK_TRUE : CK_FALSE); break;
                case CKA_ALWAYS_AUTHENTICATE: value = QByteArray(1, CK_FALSE); break;
                case CKA_PUBLIC_KEY_INFO: value = key->publicKeyDer(); break;
                default: return CKR_ATTRIBUTE_TYPE_INVALID;
                }
                if (attr.pValue && attr.ulValueLen < CK_ULONG(value.size()))
                    return CKR_BUFFER_TOO_SMALL;
                if (attr.pValue)
                    std::memcpy(attr.pValue, value.constData(), value.size());
                attr.ulValueLen = value.size();
            }
            return CKR_OK;
        };
        api.C_GetMechanismInfo = [](CK_SLOT_ID, CK_MECHANISM_TYPE mechanism, CK_MECHANISM_INFO_PTR info) -> CK_RV {
            info->flags = CKF_SIGN;
            return mechanism == CKM_SHA256_RSA_PKCS ? CKR_OK : CKR_MECHANISM_INVALID;
        };
        api.C_SignInit = [](CK_SESSION_HANDLE, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE object) -> CK_RV {
            return mechanism->mechanism == CKM_SHA256_RSA_PKCS && object == 1 ? CKR_OK : CKR_ARGUMENTS_BAD;
        };
        api.C_Sign = [](CK_SESSION_HANDLE, CK_BYTE_PTR data, CK_ULONG length,
                        CK_BYTE_PTR out, CK_ULONG_PTR size) -> CK_RV {
            QByteArray signature;
            const QByteArray message(reinterpret_cast<const char *>(data), length);
            if (!key || key->sign("rsa-pkcs1-sha256", message, signature) != SferaMachineKeys::Error::None)
                return CKR_DEVICE_ERROR;
            if (out && *size < CK_ULONG(signature.size()))
                return CKR_BUFFER_TOO_SMALL;
            *size = signature.size();
            if (out)
                std::memcpy(out, signature.constData(), *size);
            return CKR_OK;
        };
        return &api;
    }

private:
    inline static FixtureProvider provider;
    inline static std::unique_ptr<SferaMachineKeys::Binding> key;
    inline static int remaining = 0;
};
}
