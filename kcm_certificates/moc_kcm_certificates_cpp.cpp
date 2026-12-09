/****************************************************************************
** Meta object code from reading C++ file 'kcm_certificates.cpp'
**
** Created by: The Qt Meta Object Compiler version 69 (Qt 6.12.1)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include <QtCore/qmetatype.h>
#include <QtCore/qplugin.h>

#include <QtCore/qtmochelpers.h>

#include <memory>


#include <QtCore/qxptype_traits.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'kcm_certificates.cpp' doesn't include <QObject>."
#elif Q_MOC_OUTPUT_REVISION != 69
#error "This file was generated using the moc from 6.12.1. It"
#error "cannot be used with the include files from this version of Qt."
#error "(The moc has changed too much.)"
#endif

#ifndef Q_CONSTINIT
#define Q_CONSTINIT
#endif

QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
QT_WARNING_DISABLE_GCC("-Wuseless-cast")
namespace {
struct qt_meta_tag_ZN22KCMCertificatesFactoryE_t {};
} // unnamed namespace

template <> constexpr inline auto KCMCertificatesFactory::qt_create_metaobjectdata<qt_meta_tag_ZN22KCMCertificatesFactoryE_t>()
{
    namespace QMC = QtMocConstants;
    QtMocHelpers::StringRefStorage qt_stringData {
        "KCMCertificatesFactory"
    };

    QtMocHelpers::UintData qt_methods {
    };
    QtMocHelpers::UintData qt_properties {
    };
    QtMocHelpers::UintData qt_enums {
    };
    return QtMocHelpers::metaObjectData<KCMCertificatesFactory, qt_meta_tag_ZN22KCMCertificatesFactoryE_t>(QMC::MetaObjectFlag{}, qt_stringData,
            qt_methods, qt_properties, qt_enums);
}
Q_CONSTINIT const QMetaObject KCMCertificatesFactory::staticMetaObject = { {
    QMetaObject::SuperData::link<KPluginFactory::staticMetaObject>(),
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN22KCMCertificatesFactoryE_t>.stringdata,
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN22KCMCertificatesFactoryE_t>.data,
    qt_static_metacall,
    nullptr,
    qt_staticMetaObjectRelocatingContent<qt_meta_tag_ZN22KCMCertificatesFactoryE_t>.metaTypes,
    nullptr
} };

void KCMCertificatesFactory::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    auto *_t = static_cast<KCMCertificatesFactory *>(_o);
    (void)_t;
    (void)_c;
    (void)_id;
    (void)_a;
}

const QMetaObject *KCMCertificatesFactory::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *KCMCertificatesFactory::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_staticMetaObjectStaticContent<qt_meta_tag_ZN22KCMCertificatesFactoryE_t>.strings))
        return static_cast<void*>(this);
    if (!strcmp(_clname, "org.kde.KPluginFactory"))
        return static_cast< KPluginFactory*>(this);
    return KPluginFactory::qt_metacast(_clname);
}

int KCMCertificatesFactory::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = KPluginFactory::qt_metacall(_c, _id, _a);
    return _id;
}

#ifdef QT_MOC_EXPORT_PLUGIN_V2
static constexpr unsigned char qt_pluginMetaDataV2_KCMCertificatesFactory[] = {
    0xbf, 
    // "IID"
    0x02,  0x76,  'o',  'r',  'g',  '.',  'k',  'd', 
    'e',  '.',  'K',  'P',  'l',  'u',  'g',  'i', 
    'n',  'F',  'a',  'c',  't',  'o',  'r',  'y', 
    // "className"
    0x03,  0x76,  'K',  'C',  'M',  'C',  'e',  'r', 
    't',  'i',  'f',  'i',  'c',  'a',  't',  'e', 
    's',  'F',  'a',  'c',  't',  'o',  'r',  'y', 
    // "MetaData"
    0x04,  0xa4,  0x67,  'K',  'P',  'l',  'u',  'g', 
    'i',  'n',  0xa7,  0x67,  'A',  'u',  't',  'h', 
    'o',  'r',  's',  0x81,  0xa1,  0x64,  'N',  'a', 
    'm',  'e',  0x78,  0x18,  'P',  'l',  'a',  's', 
    'm',  'a',  ' ',  'N',  'i',  't',  'i',  ' ', 
    'C',  'o',  'n',  't',  'r',  'i',  'b',  'u', 
    't',  'o',  'r',  's',  0x6b,  'D',  'e',  's', 
    'c',  'r',  'i',  'p',  't',  'i',  'o',  'n', 
    0x78,  0x3a,  'I',  'm',  'p',  'o',  'r',  't', 
    ' ',  'c',  'e',  'r',  't',  'i',  'f',  'i', 
    'c',  'a',  't',  'e',  's',  ' ',  'a',  'n', 
    'd',  ' ',  'm',  'a',  'n',  'a',  'g',  'e', 
    ' ',  'w',  'h',  'i',  'c',  'h',  ' ',  'C', 
    'A',  's',  ' ',  't',  'h',  'e',  ' ',  's', 
    'y',  's',  't',  'e',  'm',  ' ',  't',  'r', 
    'u',  's',  't',  's',  0x6f,  'D',  'e',  's', 
    'c',  'r',  'i',  'p',  't',  'i',  'o',  'n', 
    '[',  't',  'r',  ']',  0x78,  0x48,  'S',  'e', 
    'r',  't',  'i',  'f',  'i',  'k',  'a',  ' ', 
    'i',  uchar('\xc3'), uchar('\xa7'), 'e',  ' ',  'a',  'k',  't', 
    'a',  'r',  uchar('\xc4'), uchar('\xb1'), 'n',  ' ',  'v',  'e', 
    ' ',  's',  'i',  's',  't',  'e',  'm',  'i', 
    'n',  ' ',  'h',  'a',  'n',  'g',  'i',  ' ', 
    'C',  'A',  '\'', 'l',  'a',  'r',  'a',  ' ', 
    'g',  uchar('\xc3'), uchar('\xbc'), 'v',  'e',  'n',  'd',  'i', 
    uchar('\xc4'), uchar('\x9f'), 'i',  'n',  'i',  ' ',  'y',  uchar('\xc3'),
    uchar('\xb6'), 'n',  'e',  't',  'i',  'n',  0x64,  'I', 
    'c',  'o',  'n',  0x74,  'p',  'r',  'e',  'f', 
    'e',  'r',  'e',  'n',  'c',  'e',  's',  '-', 
    's',  'e',  'c',  'u',  'r',  'i',  't',  'y', 
    0x64,  'N',  'a',  'm',  'e',  0x74,  'C',  'e', 
    'r',  't',  'i',  'f',  'i',  'c',  'a',  't', 
    'e',  's',  ' ',  '&',  ' ',  'T',  'r',  'u', 
    's',  't',  0x68,  'N',  'a',  'm',  'e',  '[', 
    't',  'r',  ']',  0x76,  'S',  'e',  'r',  't', 
    'i',  'f',  'i',  'k',  'a',  'l',  'a',  'r', 
    ' ',  'v',  'e',  ' ',  'G',  uchar('\xc3'), uchar('\xbc'), 'v', 
    'e',  'n',  0x67,  'W',  'e',  'b',  's',  'i', 
    't',  'e',  0x78,  0x26,  'h',  't',  't',  'p', 
    's',  ':',  '/',  '/',  'g',  'i',  't',  'h', 
    'u',  'b',  '.',  'c',  'o',  'm',  '/',  'f', 
    'a',  'k',  'e',  'l',  'o',  'g',  '/',  'p', 
    'l',  'a',  's',  'm',  'a',  '-',  'n',  'i', 
    't',  'i',  0x6f,  'X',  '-',  'K',  'D',  'E', 
    '-',  'P',  'a',  'r',  'e',  'n',  't',  'A', 
    'p',  'p',  0x68,  'k',  'c',  'o',  'n',  't', 
    'r',  'o',  'l',  0x78,  0x25,  'X',  '-',  'K', 
    'D',  'E',  '-',  'S',  'y',  's',  't',  'e', 
    'm',  '-',  'S',  'e',  't',  't',  'i',  'n', 
    'g',  's',  '-',  'P',  'a',  'r',  'e',  'n', 
    't',  '-',  'C',  'a',  't',  'e',  'g',  'o', 
    'r',  'y',  0x70,  's',  'e',  'c',  'u',  'r', 
    'i',  't',  'y',  '-',  'p',  'r',  'i',  'v', 
    'a',  'c',  'y',  0x6c,  'X',  '-',  'K',  'D', 
    'E',  '-',  'W',  'e',  'i',  'g',  'h',  't', 
    0x14, 
    0xff, 
};
QT_MOC_EXPORT_PLUGIN_V2(KCMCertificatesFactory, KCMCertificatesFactory, qt_pluginMetaDataV2_KCMCertificatesFactory)
#else
QT_PLUGIN_METADATA_SECTION
Q_CONSTINIT static constexpr unsigned char qt_pluginMetaData_KCMCertificatesFactory[] = {
    'Q', 'T', 'M', 'E', 'T', 'A', 'D', 'A', 'T', 'A', ' ', '!',
    // metadata version, Qt version, architectural requirements
    0, QT_VERSION_MAJOR, QT_VERSION_MINOR, qPluginArchRequirements(),
    0xbf, 
    // "IID"
    0x02,  0x76,  'o',  'r',  'g',  '.',  'k',  'd', 
    'e',  '.',  'K',  'P',  'l',  'u',  'g',  'i', 
    'n',  'F',  'a',  'c',  't',  'o',  'r',  'y', 
    // "className"
    0x03,  0x76,  'K',  'C',  'M',  'C',  'e',  'r', 
    't',  'i',  'f',  'i',  'c',  'a',  't',  'e', 
    's',  'F',  'a',  'c',  't',  'o',  'r',  'y', 
    // "MetaData"
    0x04,  0xa4,  0x67,  'K',  'P',  'l',  'u',  'g', 
    'i',  'n',  0xa7,  0x67,  'A',  'u',  't',  'h', 
    'o',  'r',  's',  0x81,  0xa1,  0x64,  'N',  'a', 
    'm',  'e',  0x78,  0x18,  'P',  'l',  'a',  's', 
    'm',  'a',  ' ',  'N',  'i',  't',  'i',  ' ', 
    'C',  'o',  'n',  't',  'r',  'i',  'b',  'u', 
    't',  'o',  'r',  's',  0x6b,  'D',  'e',  's', 
    'c',  'r',  'i',  'p',  't',  'i',  'o',  'n', 
    0x78,  0x3a,  'I',  'm',  'p',  'o',  'r',  't', 
    ' ',  'c',  'e',  'r',  't',  'i',  'f',  'i', 
    'c',  'a',  't',  'e',  's',  ' ',  'a',  'n', 
    'd',  ' ',  'm',  'a',  'n',  'a',  'g',  'e', 
    ' ',  'w',  'h',  'i',  'c',  'h',  ' ',  'C', 
    'A',  's',  ' ',  't',  'h',  'e',  ' ',  's', 
    'y',  's',  't',  'e',  'm',  ' ',  't',  'r', 
    'u',  's',  't',  's',  0x6f,  'D',  'e',  's', 
    'c',  'r',  'i',  'p',  't',  'i',  'o',  'n', 
    '[',  't',  'r',  ']',  0x78,  0x48,  'S',  'e', 
    'r',  't',  'i',  'f',  'i',  'k',  'a',  ' ', 
    'i',  uchar('\xc3'), uchar('\xa7'), 'e',  ' ',  'a',  'k',  't', 
    'a',  'r',  uchar('\xc4'), uchar('\xb1'), 'n',  ' ',  'v',  'e', 
    ' ',  's',  'i',  's',  't',  'e',  'm',  'i', 
    'n',  ' ',  'h',  'a',  'n',  'g',  'i',  ' ', 
    'C',  'A',  '\'', 'l',  'a',  'r',  'a',  ' ', 
    'g',  uchar('\xc3'), uchar('\xbc'), 'v',  'e',  'n',  'd',  'i', 
    uchar('\xc4'), uchar('\x9f'), 'i',  'n',  'i',  ' ',  'y',  uchar('\xc3'),
    uchar('\xb6'), 'n',  'e',  't',  'i',  'n',  0x64,  'I', 
    'c',  'o',  'n',  0x74,  'p',  'r',  'e',  'f', 
    'e',  'r',  'e',  'n',  'c',  'e',  's',  '-', 
    's',  'e',  'c',  'u',  'r',  'i',  't',  'y', 
    0x64,  'N',  'a',  'm',  'e',  0x74,  'C',  'e', 
    'r',  't',  'i',  'f',  'i',  'c',  'a',  't', 
    'e',  's',  ' ',  '&',  ' ',  'T',  'r',  'u', 
    's',  't',  0x68,  'N',  'a',  'm',  'e',  '[', 
    't',  'r',  ']',  0x76,  'S',  'e',  'r',  't', 
    'i',  'f',  'i',  'k',  'a',  'l',  'a',  'r', 
    ' ',  'v',  'e',  ' ',  'G',  uchar('\xc3'), uchar('\xbc'), 'v', 
    'e',  'n',  0x67,  'W',  'e',  'b',  's',  'i', 
    't',  'e',  0x78,  0x26,  'h',  't',  't',  'p', 
    's',  ':',  '/',  '/',  'g',  'i',  't',  'h', 
    'u',  'b',  '.',  'c',  'o',  'm',  '/',  'f', 
    'a',  'k',  'e',  'l',  'o',  'g',  '/',  'p', 
    'l',  'a',  's',  'm',  'a',  '-',  'n',  'i', 
    't',  'i',  0x6f,  'X',  '-',  'K',  'D',  'E', 
    '-',  'P',  'a',  'r',  'e',  'n',  't',  'A', 
    'p',  'p',  0x68,  'k',  'c',  'o',  'n',  't', 
    'r',  'o',  'l',  0x78,  0x25,  'X',  '-',  'K', 
    'D',  'E',  '-',  'S',  'y',  's',  't',  'e', 
    'm',  '-',  'S',  'e',  't',  't',  'i',  'n', 
    'g',  's',  '-',  'P',  'a',  'r',  'e',  'n', 
    't',  '-',  'C',  'a',  't',  'e',  'g',  'o', 
    'r',  'y',  0x70,  's',  'e',  'c',  'u',  'r', 
    'i',  't',  'y',  '-',  'p',  'r',  'i',  'v', 
    'a',  'c',  'y',  0x6c,  'X',  '-',  'K',  'D', 
    'E',  '-',  'W',  'e',  'i',  'g',  'h',  't', 
    0x14, 
    0xff, 
};
QT_MOC_EXPORT_PLUGIN(KCMCertificatesFactory, KCMCertificatesFactory)
#endif  // QT_MOC_EXPORT_PLUGIN_V2

QT_WARNING_POP
