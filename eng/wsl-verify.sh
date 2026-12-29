#!/usr/bin/env bash
# Copyright (c) marcschier. All rights reserved.
# Licensed under the MIT License. See LICENSE in the project root for license information.
# Linux build + test verification via WSL. Builds the solution and runs all test projects
# using the WSL-local .NET SDK. Run from anywhere; resolves the repo root from this script.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
export DOTNET_ROOT="$HOME/.dotnet"
export PATH="$HOME/.dotnet:$PATH"
export DOTNET_NOLOGO=1
export DOTNET_CLI_TELEMETRY_OPTOUT=1
cd "$REPO_ROOT"

. /etc/os-release
echo "== dotnet $(dotnet --version) on ${PRETTY_NAME} =="

dotnet build Dtls.slnx -c Release "$@"
# Install both the .NET 10 and .NET 11 runtimes in WSL. CI also runs tests on .NET 8.
for framework in net10.0 net11.0; do
    dotnet test tests/Dtls.UnitTests/Dtls.UnitTests.csproj -c Release -f "$framework" --no-build
    dotnet test tests/Dtls.IntegrationTests/Dtls.IntegrationTests.csproj -c Release -f "$framework" --no-build
    dotnet test tests/Dtls.Interop.Tests/Dtls.Interop.Tests.csproj -c Release -f "$framework" --no-build
done
echo "== WSL verification passed =="
