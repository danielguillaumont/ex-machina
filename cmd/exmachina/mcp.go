package main

import (
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/mcpserver"
	"github.com/danielguillaumont/ex-machina/internal/version"
)

func newMCPCmd(opts *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "mcp <snapshot.exm.db>",
		Short: "Serve a snapshot's findings to an AI assistant over MCP (stdio, read-only)",
		Long: `MCP serves one analyzed snapshot over the Model Context Protocol on
standard input and output, so an assistant such as Claude or Copilot can ask
who can wipe your fleet, by which path, and whether the second key holds.

It is read-only and offline: it loads the snapshot, analyzes it if needed,
and answers from that. It never signs in and never contacts a tenant. Tools:
summary, list_findings, who_can, principal. See docs/mcp.md.

Names in the answers come from your tenant. The server tells the assistant
to treat them as data, not instructions.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReport(cmd.Context(), opts, args[0], cmd.Flags().Changed("threshold"))
			if err != nil {
				return err
			}
			return mcpserver.New(r, version.Version).Run(cmd.Context(), &mcp.StdioTransport{})
		},
	}
}
