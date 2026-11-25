"""Emit synthetic PAC metadata buffers with Samba's NDR encoder."""

import struct
from pathlib import Path

from samba.dcerpc import krb5pac, lsa, netlogon, samr, security
from samba.ndr import ndr_pack


def groups(*rids):
    members = []
    for rid in rids:
        member = samr.RidWithAttribute()
        member.rid = rid
        member.attributes = 7
        members.append(member)
    group_array = samr.RidWithAttributeArray()
    group_array.count = len(members)
    group_array.rids = members
    return group_array


def delegation():
    info = krb5pac.PAC_CONSTRAINED_DELEGATION()
    info.proxy_target.string = "HTTP/app.example"
    services = []
    for name in ("HTTP/a.example@SMB.TEST", "HOST/b.example@SMB.TEST"):
        service = lsa.String()
        service.string = name
        services.append(service)
    info.num_transited_services = len(services)
    info.transited_services = services
    container = krb5pac.PAC_CONSTRAINED_DELEGATION_CTR()
    container.info = info
    return container


def device():
    info = krb5pac.PAC_DEVICE_INFO()
    info.rid = 1000
    info.primary_gid = 513
    info.domain_sid = security.dom_sid("S-1-5-21-1-2-3")
    info.groups = groups(513, 515)
    extra = netlogon.netr_SidAttr()
    extra.sid = security.dom_sid("S-1-5-32-545")
    extra.attributes = 7
    info.sid_count = 1
    info.sids = [extra]
    domain = krb5pac.PAC_DOMAIN_GROUP_MEMBERSHIP()
    domain.domain_sid = security.dom_sid("S-1-5-21-4-5-6")
    domain.groups = groups(543, 544)
    info.domain_group_count = 1
    info.domain_groups = [domain]
    container = krb5pac.PAC_DEVICE_INFO_CTR()
    container.info = info
    return container


def emit(name, buffer_type, info):
    buffer = krb5pac.PAC_BUFFER()
    buffer.type = buffer_type
    buffer.info = info
    packet = krb5pac.PAC_DATA()
    packet.num_buffers = 1
    packet.buffers = [buffer]
    encoded = ndr_pack(packet)
    actual_type, size, offset = struct.unpack_from("<IIQ", encoded, 8)
    assert actual_type == buffer_type
    Path(__file__).with_name(name + ".hex").write_text(encoded[offset:offset + size].hex() + "\n")


if __name__ == "__main__":
    emit("pac-delegation", krb5pac.PAC_TYPE_CONSTRAINED_DELEGATION, delegation())
    emit("pac-device", krb5pac.PAC_TYPE_DEVICE_INFO, device())
