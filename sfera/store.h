#pragma once

#include <QByteArray>
#include <QByteArrayView>
#include <QList>
#include <QString>

class Store {
public:
    enum class Error {
        None,
        InvalidContainer,
        InvalidPassword,
        AlreadyExists,
        NotFound,
        Unavailable,
        UnsupportedKey,
        Failed,
    };

    Error import(QByteArrayView container, QByteArrayView password, QString &id) const;
    Error list(QList<QByteArray> &certificates) const;
    Error sign(const QString &id, QByteArrayView data, QByteArray &signature) const;
    Error remove(const QString &id) const;
};
