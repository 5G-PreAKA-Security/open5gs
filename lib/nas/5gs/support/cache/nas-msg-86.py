ies = []
ies.append({ "iei" : "", "value" : "ngKSI", "type" : "key set identifier", "reference" : "9.11.3.32", "presence" : "M", "format" : "V", "length" : "1/2"})
ies.append({ "iei" : "", "value" : "ABBA", "type" : "ABBA", "reference" : "9.11.3.10", "presence" : "M", "format" : "LV", "length" : "3-n"})
ies.append({ "iei" : "21", "value" : "Authentication parameter RAND", "type" : "Authentication parameter RAND", "reference" : "9.11.3.16", "presence" : "O", "format" : "TV", "length" : "17"})
ies.append({ "iei" : "20", "value" : "Authentication parameter AUTN", "type" : "Authentication parameter AUTN", "reference" : "9.11.3.15", "presence" : "O", "format" : "TLV", "length" : "18"})
ies.append({ "iei" : "78", "value" : "EAP message", "type" : "EAP message", "reference" : "9.11.2.2", "presence" : "O", "format" : "TLV-E", "length" : "7-1503"})
# presec (V13) IEs, not in TS 24.501; kept last, signature IE last
ies.append({ "iei" : "7A", "value" : "PreSec mode indicator", "type" : "PreSec mode indicator", "reference" : "PRESEC.4", "presence" : "O", "format" : "TLV-E", "length" : "4"})
ies.append({ "iei" : "7C", "value" : "PreSec AMF NAS public key", "type" : "PreSec public key", "reference" : "PRESEC.1", "presence" : "O", "format" : "TLV-E", "length" : "35"})
ies.append({ "iei" : "7D", "value" : "PreSec AMF NAS nonce", "type" : "PreSec nonce", "reference" : "PRESEC.2", "presence" : "O", "format" : "TLV-E", "length" : "19"})
ies.append({ "iei" : "7F", "value" : "PreSec signature", "type" : "PreSec signature", "reference" : "PRESEC.5", "presence" : "O", "format" : "TLV-E", "length" : "67"})
msg_list[key]["ies"] = ies
