ies = []
ies.append({ "iei" : "78", "value" : "EAP message", "type" : "EAP message", "reference" : "9.11.2.2", "presence" : "O", "format" : "TLV-E", "length" : "7-1503"})
# presec (V13) D10: Sig_Rej_DL (64 B) or Tag_Rej (16 B), must be last
ies.append({ "iei" : "7F", "value" : "PreSec reject auth", "type" : "PreSec reject auth", "reference" : "PRESEC.7", "presence" : "O", "format" : "TLV-E", "length" : "19-67"})
msg_list[key]["ies"] = ies
