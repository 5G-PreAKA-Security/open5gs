# presec: Pre-Security Initial Access (V13) crypto module.
# The .c/.h files are synced from the presec project repo
# (presec/tools/presec_sync_src.sh); do not edit them here.

libpresec_sources = files('''
    presec_crypto.h
    presec_crypto.c
    presec_perf.h
    presec_proto.h
    presec_proto.c
'''.split())

libpresec_crypto_dep = dependency('libcrypto', required : true)

libpresec_inc = include_directories('.')

libpresec = static_library('ogspresec',
    sources : libpresec_sources,
    include_directories : libpresec_inc,
    dependencies : libpresec_crypto_dep,
    pic : true,
    install : false)

libpresec_dep = declare_dependency(
    link_with : libpresec,
    include_directories : libpresec_inc,
    dependencies : libpresec_crypto_dep)
