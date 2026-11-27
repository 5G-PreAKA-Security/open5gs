ies = []
ies.append({ "iei" : "2D", "value" : "Authentication response parameter", "type" : "Authentication response parameter", "reference" : "9.11.3.17", "presence" : "O", "format" : "TLV", "length" : "18"})
ies.append({ "iei" : "78", "value" : "EAP message", "type" : "EAP message", "reference" : "9.11.2.2", "presence" : "O", "format" : "TLV-E", "length" : "7-1503"})
# presec (V13) IE, not in TS 24.501; must be last
ies.append({ "iei" : "7F", "value" : "PreSec auth tag", "type" : "PreSec auth tag", "reference" : "PRESEC.6", "presence" : "O", "format" : "TLV-E", "length" : "19"})
msg_list[key]["ies"] = ies
