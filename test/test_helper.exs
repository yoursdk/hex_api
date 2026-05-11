# Exclude live integration tests by default. They hit real hex.pm
# (and may need credentials), so they're opt-in via either:
#
#   * `HEX_API_LIVE=1 mix test`            — enables via env var
#   * `mix test --include live`            — enables via flag
#
# Either path runs the suite. `--include` always wins over
# `--exclude` in ExUnit, so the flag form works regardless of env.
excludes =
  if System.get_env("HEX_API_LIVE") in ["1", "true"] do
    []
  else
    [:live]
  end

ExUnit.start(exclude: excludes)
