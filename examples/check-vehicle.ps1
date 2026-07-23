param(
    [Parameter(Mandatory = $true)]
    [string]$Checker,
    [string]$State = "vehicle.state"
)

& $Checker `
    --certificate "tests/fixtures/vehicle.cert" `
    --state $State `
    --expected-software-version "drive-stack-3.2.0" `
    --expected-policy-version "2026.07" `
    --expected-policy-sha256 "099a91ca350d5f2c977af6994a9c2ae08d88317c0b1a0c9720b3fec8a9517ece"

exit $LASTEXITCODE

