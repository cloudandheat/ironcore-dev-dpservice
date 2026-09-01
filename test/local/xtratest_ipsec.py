# SPDX-FileCopyrightText: 2023 SAP SE or an SAP affiliate company and IronCore contributors
# SPDX-License-Identifier: Apache-2.0

import pytest
import shlex
import subprocess
import threading

from helpers import *
from grpc_client import GrpcClient
from base64 import b64encode
from time import sleep
from conftest import _dp_service

@pytest.fixture(scope="function")
def dp_service(request, build_path, port_redundancy, fast_flow_timeout, ha_mode, sync_setup):
	return _dp_service(request, build_path, port_redundancy, fast_flow_timeout, secondary=False, ha=ha_mode)

@pytest.fixture(scope="function")
def prepare_ifaces(request, dp_service, grpc_client):
	if request.config.getoption("--attach"):
		dp_service.attach(grpc_client)
		return
	conf.ifaces.reload()
	print("---- Interfaces init -----")
	dp_service.init_ifaces(grpc_client)
	print("--------------------------")

@pytest.fixture(scope="function")
def prepare_ipv4(prepare_ifaces):
	print("-------- IPs init --------")
	request_ip(VM1)
	request_ip(VM2)
	request_ip(VM3)
	print("--------------------------")
	return prepare_ifaces

#SA infos
SA_vni=0 #why?
SA_SPI_dps_in=4711
SA_SPI_dps_out=4712
SA_algo="AES-GCM-256"
key = b'BBBBBFBBBBBBBBBBBBBBBBBBBBBBBBBB'
salt = b'BBZB'

#TODO - this should use the buildpath and nothing hardcoded
grpc_client = GrpcClient("../../build")
spi_scapy_in=SA_SPI_dps_out
spi_scapy_out=SA_SPI_dps_in
cws = key+salt
sa_in = SecurityAssociation(ESP, spi=spi_scapy_in, crypt_algo='AES-GCM', crypt_key=cws, crypt_icv_size=16, esn_en=True, esn=0)
sa_out = SecurityAssociation(ESP, spi=spi_scapy_out, crypt_algo='AES-GCM', crypt_key=cws, crypt_icv_size=16, esn_en=True, esn=0)
sa_in2 = SecurityAssociation(ESP, spi=spi_scapy_in+2, crypt_algo='AES-GCM', crypt_key=cws, crypt_icv_size=16, esn_en=True, esn=0)
sa_out2 = SecurityAssociation(ESP, spi=spi_scapy_out+2, crypt_algo='AES-GCM', crypt_key=cws, crypt_icv_size=16, esn_en=True, esn=0)
sas = [sa_in, sa_out, sa_in2, sa_out2]
current_out_sa = sa_out
#seq_num defaults to 1, esn meaning unclear - likely high bits
#iv = b'\x00\x00\x00\x00\x00\x00\x00\x01'

def decrypt_packet(pkt, sa):
	ret = sa.decrypt(pkt[IPv6], verify=True, esn_en=True)
	return ret

def encrypt_packet(pkt, sa):
	print(f"spi of SA is: {sa.spi}")
	iv = struct.pack('!LL', sa.esn, sa.seq_num)
	ret = sa.encrypt(pkt, iv=iv, esn_en=True)
	return ret

def ipv4_in_ipv6_icmp_responder_encrypted(pf_name, vm_ipv6):
	pkt = sniff_packet(pf_name, is_esp_pkt)
	assert pkt[IPv6].dst == neigh_vni1_ul_ipv6, \
		"Invalid destination in encaped request"
	#keep a copy to restore the MAC addresses, decrypt works in place
	pc = pkt.copy()
	spi = pc[ESP].spi
	sa = None
	for s in sas:
		if(s.spi == spi):
			sa = s
			break
	assert sa is not None, f"Could not find matching SA for SPI {spi}"
	pkt = decrypt_packet(pkt, sa)
	assert is_icmp_pkt(pkt), "Decrypted packet is not ICMP"
	reply_pkt = (IPv6(dst=vm_ipv6, src=pkt[IPv6].dst) /
				 IP(dst=pkt[IP].src, src=pkt[IP].dst) /
				 ICMP(type=0))
	#print(f"unencrypted return package: {rc.summary()}")
	reply_pkt = encrypt_packet(reply_pkt, current_out_sa)
	reply_pkt = Ether(dst=pc[Ether].src, src=pc[Ether].dst) / reply_pkt
	delayed_sendp(reply_pkt, pf_name)


#copied from encap
def ipv4_in_ipv6_icmp_responder(pf_name, vm_ipv6):
	pkt = sniff_packet(pf_name, is_encaped_icmp_pkt)
	assert pkt[IPv6].dst == neigh_vni1_ul_ipv6, \
		"Invalid destination in encaped request"
	reply_pkt = (Ether(dst=pkt[Ether].src, src=pkt[Ether].dst) /
				 IPv6(dst=vm_ipv6, src=pkt[IPv6].dst) /
				 IP(dst=pkt[IP].src, src=pkt[IP].dst) /
				 ICMP(type=0))
	delayed_sendp(reply_pkt, pf_name)

def send_ipv4_icmp(dst_ip, pf_name, responder, vm_ipv6):
	threading.Thread(target=responder, args=(pf_name, vm_ipv6)).start()
	icmp_echo_pkt = (Ether(dst=PF0.mac, src=VM1.mac) /
					 IP(dst=dst_ip, src=VM1.ip) /
					 ICMP(type=8))
	delayed_sendp(icmp_echo_pkt, VM1.tap)
	pkt = sniff_packet(VM1.tap, is_icmp_pkt)
	assert pkt[ICMP].type == 0, \
		"Wrong ICMP reply"


def create_sa(spi, target_ip, target_vni, direction, crypt_algo, crypt_key, crypt_salt):
	grpc_client.addSA(spi, target_ip, target_vni, direction, crypt_algo, b64encode(crypt_key).decode(), b64encode(crypt_salt).decode())

def del_sa(spi):
	grpc_client.delSA(spi)

def test_unencrypted_to_encrypted(prepare_ipv4):
	#from senders perspective nothing should change - send two packets, expect the same
	send_ipv4_icmp(f"{neigh_vni1_ov_ip_prefix}.102", PF0.tap, ipv4_in_ipv6_icmp_responder, VM1.ul_ipv6)
	create_sa(SA_SPI_dps_in, neigh_vni1_ul_ipv6, SA_vni, "INGRESS", SA_algo, key, salt)
	create_sa(SA_SPI_dps_out, neigh_vni1_ul_ipv6, SA_vni, "EGRESS", SA_algo, key, salt)
	send_ipv4_icmp(f"{neigh_vni1_ov_ip_prefix}.102", PF0.tap, ipv4_in_ipv6_icmp_responder_encrypted, VM1.ul_ipv6)
	#cleanup - till the things gets reinited
	#del_sa(SA_SPI_dps_in)
	#del_sa(SA_SPI_dps_out)

def test_ipv4_in_ipv6_encrypted(prepare_ipv4, port_redundancy):
	create_sa(SA_SPI_dps_in, neigh_vni1_ul_ipv6, SA_vni, "INGRESS", SA_algo, key, salt)
	create_sa(SA_SPI_dps_out, neigh_vni1_ul_ipv6, SA_vni, "EGRESS", SA_algo, key, salt)
	#the two lines that are commented out need to be there when the tests don't build on each other any longer
	send_ipv4_icmp(f"{neigh_vni1_ov_ip_prefix}.102", PF0.tap, ipv4_in_ipv6_icmp_responder_encrypted, VM1.ul_ipv6)
	#del_sa(SA_SPI_dps_in)
	#del_sa(SA_SPI_dps_out)


def test_sa_rotation_simple(prepare_ipv4):
	create_sa(SA_SPI_dps_in, neigh_vni1_ul_ipv6, SA_vni, "INGRESS", SA_algo, key, salt)
	create_sa(SA_SPI_dps_out, neigh_vni1_ul_ipv6, SA_vni, "EGRESS", SA_algo, key, salt)
	send_ipv4_icmp(f"{neigh_vni1_ov_ip_prefix}.102", PF0.tap, ipv4_in_ipv6_icmp_responder_encrypted, VM1.ul_ipv6)
	
	create_sa(SA_SPI_dps_in+2, neigh_vni1_ul_ipv6, SA_vni, "INGRESS", SA_algo, key, salt)
	create_sa(SA_SPI_dps_out+2, neigh_vni1_ul_ipv6, SA_vni, "EGRESS", SA_algo, key, salt)
	del_sa(SA_SPI_dps_in)
	del_sa(SA_SPI_dps_out)
	
	global current_out_sa
	current_out_sa = sa_out2
	send_ipv4_icmp(f"{neigh_vni1_ov_ip_prefix}.102", PF0.tap, ipv4_in_ipv6_icmp_responder_encrypted, VM1.ul_ipv6)


'''
Test To-Do List:
- tests depend on being executed one after another
	- needs reinit of dpservice or delete function
	- they should generally not be independent from one another...should they?
- some sort of ensurance that mapping from spd hashmap idx to spd entry array holds
	- i.e. that we can't come in the situation that the idx of the hashmap changes somehow
	- either implement check for it or find matching part of docs that state it...rather implement check anyway

def test_key_rotation_during_send(prepare_ipv4, port_redundancy):
	- as test_sa_rotation_simple but while packages are being sent

'''


if __name__ == "__main__":
	test()