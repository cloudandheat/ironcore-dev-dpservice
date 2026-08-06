# Dataplane Service

[![REUSE status](https://api.reuse.software/badge/github.com/ironcore-dev/dpservice)](https://api.reuse.software/info/github.com/ironcore-dev/dpservice)
[![GitHub License](https://img.shields.io/static/v1?label=License&message=Apache-2.0&color=blue)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://makeapullrequest.com)

## PoC Status
The status of dpservice on this branch is a PoC to show the first integrations of IPsec in the project.  
It is not tested in a real deployment but only via the scapy tests under `test/local`.  
There, an `xtratest_ipsec.py` was added that uses the new functionality. `runtest.sh` should also still work.  
All tests were done in a docker container based on the image built from `Dockerfile_dev`. It can be built and run as shown further below. 
Prerequisites for the container should be the same as for the testing container in the original dpservice repository.  
The `Dockerfile` for the docker tester image described in the [docs](https://github.com/ironcore-dev/dpservice/tree/main/docs/testing#docker) was slightly adjusted and should also still work for executing the new test cases. So using the image built from `Dockerfile_dev` is thus not strictly necessary.

```
#build the container image
docker build -f Dockerfile_dev -t dpservice:dev_poc .

#start the container
docker run -it --rm --privileged --mount type=bind,source=/dev/hugepages,target=/dev/hugepages --mount type=bind,source="$(pwd)",target=/dpservice -p 1337:1337 --name dpservice_dev dpservice:dev_poc bash

#in the container...
#compile the code
meson setup build -Dbuild_dpservice_cli=true -Dbuildtype=debug --reconfigure
ninja -C build

#run the testcase
cd test/local
pytest-3 xtratest_ipsec.py --ipsec

#running all tests should also still work
./runtest.py
```

The tests are effectively a copy of the `test_encap.py` with the addition of using security associations to de- and encrypt packages.
They also use the grpc interface additions to create and delete SAs in dpservice. 

Currently, the functionality of the ipsec parts of the application are controlled by the config flag `enable-ipsec-for-ipv6-overlay` (Yes, the name is confusing/wrong and should end with `underlay` instead). If not set, the operations in the decrypt/encrypt nodes are skipped and the application should behave as before. Hence, the extraflag `--ipsec` for the `xtratest_ipsec.py` that sets the config flag when starting dpservice.

No tests have yet been made with real connected VMs, outside of the docker container or in ironcore-in-a-box. That is still to do.  

Handling the ipsec infrastructure happens in `src/ipsec.c`. Encrypting/decryption of outgoing/incoming packets is done in the graph nodes `src/nodes/ipsec_encrypt_node.c`, `src/nodes/ipsec_decrypt_node.c` which both use `src/nodes/crypto_node.c`. When the test is executed the application should generate a new `.dot` file for the created graph. The graph shows that the nodes are settled in between encap and tx for encrypt and cls and decap for decrypt. Nothing is offloaded to hardware yet, so the rte_flow parts of the application are not touched so far.  


## Overview

Dataplane Service in short form dpservice is a L3 virtual router with basic L2 capabilites and with IP in IPv6 tunneling for the uplink traffic. It uses [SRIOV](https://en.wikipedia.org/wiki/Single-root_input/output_virtualization) based Virtual Functions as its virtual ports. A virtual machine or a bare metal machine (In case dpservice running directly on SmartNIC) can be plugged to SRIOV VFs.

- It can operate in offloaded and non-offloaded mode.
  - Offload mode means first packet of each flow flowing over dpservice will be handled in software and then the flow will be offloaded to the hardware. (Using [DPDK](https://core.dpdk.org/doc/) rte_flow)
  - Non-offloaded mode handles the whole traffic in software using [PMD](https://doc.dpdk.org/guides/prog_guide/poll_mode_drv.html) drivers and dedicated CPU cores.

- Uses [DPDK Graph Framework](https://doc.dpdk.org/guides/prog_guide/graph_lib.html) for the data plane.
- [rte_flow](https://doc.dpdk.org/guides/prog_guide/rte_flow.html) offloading between the Virtual Machines(VMs) on a single hypervisor and ip in ipv6 decap/encap offloading between hypervisors.
- GRPC support to add virtual network interfaces and routes. There is a C++ based GRPC
  test client (CLI) which can connect to the GRPC server. See the examples under [docs](/docs).
- There is also a golang based [GRPC client](https://github.com/ironcore-dev/dpservice/tree/main/cli/dpservice-cli) which is easier to use.
- A kubernetes controller abstraction on top of the provided GRPC interface is availiable as well. It is called [metalnet](https://github.com/ironcore-dev/metalnet).
- DHCPv4, DHCPv6, Neighbour Discovery, ARP protocols supported (Sub-set implementations.).
- IPv4 and IPv6 overlay support.
- Virtual IP support for the virtual network interfaces.
- Loadbalancer support with maglev hashing.
- Horizantally scalable NAT Gateway support.
- Automated test support with [pytest](https://docs.pytest.org/) and [scapy](https://scapy.net/).

## Installation, using and developing

For more details please refer to documentation folder [docs](/docs)

## Contributing

We`d love to get a feedback from you.
Please report bugs, suggestions or post question by opening a [Github issue](https://github.com/ironcore-dev/dpservice/issues)

## Licensing

Copyright 2025 SAP SE or an SAP affiliate company and IronCore contributors. Please see our [LICENSE](/LICENSES) for
copyright and license information. Detailed information including third-party components and their licensing/copyright
information is available [via the REUSE tool](https://api.reuse.software/info/github.com/ironcore-dev/dpservice).

<p align="center"><img alt="Bundesministerium für Wirtschaft und Energie (BMWE)-EU funding logo" src="https://apeirora.eu/assets/img/BMWK-EU.png" width="400"/></p>
