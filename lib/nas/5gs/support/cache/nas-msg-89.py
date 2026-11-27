ies = []
ies.append({ "iei" : "", "value" : "5GMM cause", "type" : "5GMM cause", "reference" : "9.11.3.2", "presence" : "M", "format" : "V", "length" : "1"})
ies.append({ "iei" : "30", "value" : "Authentication failure parameter", "type" : "Authentication failure parameter", "reference" : "9.11.3.14", "presence" : "O", "format" : "TLV", "length" : "16"})
# presec (V13) D10: Sig_Rej_DL (64 B) or Tag_Rej (16 B), must be last
ies.append({ "iei" : "7F", "value" : "PreSec reject auth", "type" : "PreSec reject auth", "reference" : "PRESEC.7", "presence" : "O", "format" : "TLV-E", "length" : "19-67"})
msg_list[key]["ies"] = ies
