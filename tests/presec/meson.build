# presec vector test: reproduces presec_vectors.json (synced from the presec
# project repo) with this build's presec module and libcrypto.

testpresec_exe = executable('presec-vectors',
    sources : files('presec_vectors_test.c', 'presec_vectors.h'),
    include_directories : include_directories('.'),
    dependencies : libpresec_dep)

test('presec-vectors', testpresec_exe, is_parallel : false, suite: 'presec')

# T4: generated 5GMM codec handles the presec NAS IEs (round-trip with the vector messages)
testpresec_nas_exe = executable('presec-nas-codec',
    sources : files('presec_nas_codec_test.c', 'presec_vectors.h'),
    include_directories : [include_directories('.'), srcinc],
    dependencies : libnas_5gs_dep)

test('presec-nas-codec', testpresec_nas_exe, is_parallel : false, suite: 'presec')

# T5: asn1c NGAP decodes id-PreSecTH0 in InitialUEMessage (bytes encoded by OCUDU)
testpresec_ngap_exe = executable('presec-ngap',
    sources : files('presec_ngap_test.c', 'presec_vectors.h'),
    include_directories : [include_directories('.'), srcinc],
    dependencies : libngap_dep)

test('presec-ngap', testpresec_ngap_exe, is_parallel : false, suite: 'presec')
