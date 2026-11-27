# presec vector test: reproduces presec_vectors.json (synced from the presec
# project repo) with this build's presec module and libcrypto.

testpresec_exe = executable('presec-vectors',
    sources : files('presec_vectors_test.c', 'presec_vectors.h'),
    include_directories : include_directories('.'),
    dependencies : libpresec_dep)

test('presec-vectors', testpresec_exe, is_parallel : false, suite: 'presec')
