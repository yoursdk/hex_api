defmodule HexApi.MixProject do
  use Mix.Project

  @version "0.1.0"

  def project do
    [
      app: :hex_api,
      version: @version,
      elixir: "~> 1.15",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      description: description(),
      package: package(),
      name: "HexApi",
      docs: docs()
    ]
  end

  def application do
    [extra_applications: [:crypto, :public_key, :logger]]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      {:req, "~> 0.5"},
      {:jason, "~> 1.4"},
      # `~> 0.15` blocks pre-0.12.1 versions that lack the fix for
      # CVE-2026-21619 (unsafe Erlang term deserialization) and pre-0.14.1
      # versions that lack tarball gzip-bomb protection. Pin matches the
      # version we test against.
      {:hex_core, "~> 0.15"},
      {:plug, "~> 1.16", only: :test},
      {:ex_doc, "~> 0.34", only: :dev, runtime: false}
    ]
  end

  defp description do
    "An Elixir SDK for hex.pm. Covers the JSON API (packages, releases, " <>
      "owners, keys, users, organizations, docs) and the signed " <>
      "Repository API (names, versions, package metadata, tarballs). " <>
      "Built on Req."
  end

  defp package do
    [
      licenses: ["MIT"],
      links: %{"hex.pm docs" => "https://hex.pm/docs/usage"},
      files: ~w(lib mix.exs README.md LICENSE .formatter.exs)
    ]
  end

  defp docs do
    [
      main: "readme",
      extras: ["README.md"],
      source_ref: "v#{@version}"
    ]
  end
end
