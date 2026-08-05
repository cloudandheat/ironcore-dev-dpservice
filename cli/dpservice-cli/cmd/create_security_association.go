// SPDX-FileCopyrightText: 2022 SAP SE or an SAP affiliate company and IronCore contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"fmt"
	"net/netip"
	"os"

	"github.com/ironcore-dev/dpservice/cli/dpservice-cli/flag"
	"github.com/ironcore-dev/dpservice/cli/dpservice-cli/util"
	"github.com/ironcore-dev/dpservice/go/dpservice-go/api"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func CreateSecurityAssociation(dpdkClientFactory DPDKClientFactory, rendererFactory RendererFactory) *cobra.Command {
	var (
		opts CreateSecurityAssociationOptions
	)

	cmd := &cobra.Command{
		Use:     "securityAssociation <--id> <--ipv4> [<--ipv6>] <--vni> <--device> [<--underlay>] [<--total-meter-rate>] [<--public-meter-rate>]",
		Short:   "Create a Security Association",
		Example: "dpservice-cli create securityAssociation --spi=17 --vni=12 --ipv6=fc00:2::64:0:1 --direction=egress --crypt_algo=none --crypt_key=VGhpc0lzQTMyQnl0ZUxvbmdQYXNzd29yZCEhISEhISEK --crypt_salt=U0FMVAo=",
		Aliases: InterfaceAliases,
		Args:    cobra.ExactArgs(0),
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunCreateSecurityAssociation(
				cmd.Context(),
				dpdkClientFactory,
				rendererFactory,
				opts,
			)
		},
	}
	opts.AddFlags(cmd.Flags())

	util.Must(opts.MarkRequiredFlags(cmd))

	return cmd
}

type CreateSecurityAssociationOptions struct {
	SPI       uint32     `json:"spi"`
	Direction string     `json:"direction"` //let outgoing be 1 (true) and incoming be 0 (false)
	VNI       uint32     `json:"vni"`
	IPv6      netip.Addr `json:"ipv6_address"`
	CryptAlgo string     `json:"crypt_algo"`
	CryptKey  []byte     `json:"crypt_key"`
	CryptSalt []byte     `json:"crypt_salt"`
}

func (o *CreateSecurityAssociationOptions) AddFlags(fs *pflag.FlagSet) {
	fs.Uint32Var(&o.SPI, "spi", o.SPI, "SPI of the Security Association.")
	fs.StringVar(&o.Direction, "direction", o.Direction, "Direction (ingress (0) / egress (1)).")
	fs.Uint32Var(&o.VNI, "vni", o.VNI, "VNI the Security Association is valid for.")
	flag.AddrVar(fs, &o.IPv6, "ipv6", o.IPv6, "IPv6 address of source/destination the Security Association is valid for.")
	fs.StringVar(&o.CryptAlgo, "crypt_algo", o.CryptAlgo, "Cryptographic algorithm to use (currently only AES-GCM-256 and None).")
	fs.BytesBase64Var(&o.CryptKey, "crypt_key", o.CryptKey, "Key to use for de/encryption (32 Byte, Base64 encoded)")
	fs.BytesBase64Var(&o.CryptSalt, "crypt_salt", o.CryptSalt, "Salt to use for de/encryption (4 Byte, Base64 encoded)")
}

func (o *CreateSecurityAssociationOptions) MarkRequiredFlags(cmd *cobra.Command) error {
	for _, name := range []string{"spi", "direction", "vni", "ipv6", "crypt_algo"} {
		if err := cmd.MarkFlagRequired(name); err != nil {
			return err
		}
	}
	return nil
}

func RunCreateSecurityAssociation(ctx context.Context, dpdkClientFactory DPDKClientFactory, rendererFactory RendererFactory, opts CreateSecurityAssociationOptions) error {
	client, cleanup, err := dpdkClientFactory.NewClient(ctx)
	if err != nil {
		return fmt.Errorf("error creating dpdk client: %w", err)
	}
	defer DpdkClose(cleanup)

	sa, err := client.CreateSecurityAssociation(ctx, &api.SecurityAssociation{
		SecurityAssociationMeta: api.SecurityAssociationMeta{},
		Spec: api.SecurityAssociationSpec{
			SPI:       opts.SPI,
			Direction: opts.Direction,
			VNI:       opts.VNI,
			IPv6:      &opts.IPv6,
			CryptAlgo: opts.CryptAlgo,
			CryptKey:  opts.CryptKey,
			CryptSalt: opts.CryptSalt,
		},
	})
	if err != nil {
		return fmt.Errorf("error creating Security Association: %w", err)
	}

	return rendererFactory.RenderObject(fmt.Sprintf("created, Security Association: %d", sa.Spec.SPI), os.Stdout, sa)
}
