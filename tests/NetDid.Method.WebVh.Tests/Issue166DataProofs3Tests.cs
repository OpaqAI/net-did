using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AwesomeAssertions;
using DataProofsDotnet.DataIntegrity;
using NetCid;
using NetCrypto;
using NetDid.Core.Exceptions;

namespace NetDid.Method.WebVh.Tests;

/// <summary>
/// Issue #166: DataProofsDotnet.Core 2.1.0 → 3.0.0. Pins what 3.0.0 newly refuses where did:webvh
/// hands it untrusted proofs. Each timestamp proof is signed by hand over exactly the JSON it
/// carries. The canonical controls prove the hand signer, and every refused case resolved with
/// 2.1.0, so its signature is valid and only the timestamp rule refuses it.
/// </summary>
public class Issue166DataProofs3Tests
{
    private readonly DefaultKeyGenerator _keyGen = new();
    private readonly DefaultCryptoProvider _crypto = new();

    /// <summary>Member, value, and whether the proof may be accepted.</summary>
    public static TheoryData<string, string, bool> Timestamps => new()
    {
        { "created", "2026-01-01T00:00:00Z", true },
        { "created", "2026-01-01T00:00:00+00:00", true },
        { "created", "2026-01-01T00:00:00Z\n", false },
        { "created", "02026-01-01T00:00:00Z", false },
        { "expires", "2099-12-31T23:59:59Z", true },
        { "expires", "2099-12-31T23:59:59Z\n", false },
        { "expires", "02099-12-31T23:59:59Z", false },
    };

    [Theory]
    [MemberData(nameof(Timestamps))]
    public async Task Issue166_ControllerProofTimestamp_OutsideDateTimeStamp_ResolvesInvalidDidLog(
        string member, string value, bool accepted)
    {
        var (did, entry, key) = await CreateGenesisAsync();
        entry.Remove("proof");
        entry["proof"] = new JsonArray(HandSign(entry.ToJsonString(), key, member, value));

        var resolved = await ResolveAsync(did, entry, witnessFile: null);

        resolved.Should().Be(accepted ? null : "invalidDidLog");
    }

    [Theory]
    [MemberData(nameof(Timestamps))]
    public async Task Issue166_WitnessProofTimestamp_OutsideDateTimeStamp_IsNotAnApproval(
        string member, string value, bool accepted)
    {
        var witness = _keyGen.Generate(KeyType.Ed25519);
        var (did, entry, _) = await CreateGenesisAsync($"did:key:{witness.MultibasePublicKey}");
        var versionId = entry["versionId"]!.GetValue<string>();
        var signed = new JsonObject { ["versionId"] = versionId }.ToJsonString();
        var witnessFile = new JsonArray(new JsonObject
        {
            ["versionId"] = versionId,
            ["proof"] = new JsonArray(HandSign(signed, witness, member, value)),
        });

        var resolved = await ResolveAsync(did, entry, witnessFile);

        resolved.Should().Be(accepted ? null : "witnessValidationFailed");
    }

    [Theory]
    [InlineData(false, "2026-01-01T00:00:00Z", true)]
    [InlineData(true, "2026-01-01T00:00:00Z", true)]
    [InlineData(false, "2026-01-01T00:00:00Z\n", false)]
    [InlineData(true, "2026-01-01T00:00:00Z\n", false)]
    public async Task Issue166_UpdateOrDeactivate_LogWithRefusedProofTimestamp_Throws(
        bool deactivate, string created, bool accepted)
    {
        var (did, entry, key) = await CreateGenesisAsync();
        entry.Remove("proof");
        entry["proof"] = new JsonArray(HandSign(entry.ToJsonString(), key, "created", created));
        var log = Encoding.UTF8.GetBytes(entry.ToJsonString() + "\n");
        var signer = new KeyPairSigner(key, _crypto);
        var method = new DidWebVhMethod(new MockWebVhHttpClient());

        Func<Task> act = deactivate
            ? () => method.DeactivateAsync(did, new DidWebVhDeactivateOptions { CurrentLogContent = log, SigningKey = signer })
            : () => method.UpdateAsync(did, new DidWebVhUpdateOptions { CurrentLogContent = log, SigningKey = signer });

        if (accepted)
            await act.Should().NotThrowAsync("the canonical timestamp is the control");
        else
            await act.Should().ThrowAsync<LogChainValidationException>()
                .WithMessage("*'created' is not a valid dateTimeStamp*", "the signature is valid");
    }

    /// <summary>
    /// NetDid refuses a null proof member at its own parse boundary (<see cref="NullProofMemberTests"/>).
    /// 2.1.0 verified such a proof, because it hashed its proof model rather than the proof received
    /// (OpaqAI/dataproofs-dotnet#100), so that check was the only defense. This pins the second one.
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData("id")]
    [InlineData("expires")]
    [InlineData("challenge")]
    [InlineData("domain")]
    [InlineData("nonce")]
    [InlineData("previousProof")]
    [InlineData("@context")]
    public async Task Issue166_Pipeline_RefusesANullMemberAddedWithoutTheKey(string? member)
    {
        var (_, entry, key) = await CreateGenesisAsync();
        if (member is not null)
            entry["proof"]![0]!.AsObject()[member] = null;

        using var document = JsonDocument.Parse(entry.ToJsonString());
        var result = await new DataIntegrityProofPipeline().VerifyAsync(
            document.RootElement,
            new WebVhUpdateKeyResolver([key.MultibasePublicKey]),
            new ProofVerificationOptions { ExpectedProofPurpose = "assertionMethod" },
            TestContext.Current.CancellationToken);

        result.Verified.Should().Be(member is null, "only the untouched proof is the one that was signed");
    }

    private async Task<(string Did, JsonObject Entry, KeyPair Key)> CreateGenesisAsync(string? witnessDid = null)
    {
        var key = _keyGen.Generate(KeyType.Ed25519);
        var created = await new DidWebVhMethod(new MockWebVhHttpClient()).CreateAsync(new DidWebVhCreateOptions
        {
            Domain = "example.com",
            UpdateKey = new KeyPairSigner(key, _crypto),
            WitnessDids = witnessDid is null ? null : [witnessDid],
            WitnessThreshold = witnessDid is null ? 0 : 1,
        });
        var log = (string)created.Artifacts![DidWebVhArtifacts.DidJsonl];
        return (created.Did.Value, JsonNode.Parse(log)!.AsObject(), key);
    }

    /// <summary>The resolution error, or <c>null</c> when the DID resolves.</summary>
    private static async Task<string?> ResolveAsync(string did, JsonObject entry, JsonArray? witnessFile)
    {
        var http = new MockWebVhHttpClient();
        http.SetLogResponse(DidUrlMapper.MapToLogUrl(did), Encoding.UTF8.GetBytes(entry.ToJsonString() + "\n"));
        if (witnessFile is not null)
            http.SetWitnessResponse(
                DidUrlMapper.MapToWitnessUrl(did), Encoding.UTF8.GetBytes(witnessFile.ToJsonString()));

        var resolved = await new DidWebVhMethod(http).ResolveAsync(did);
        return resolved.ResolutionMetadata.Error;
    }

    /// <summary>
    /// eddsa-jcs-2022 by hand: Ed25519 over SHA-256(JCS(proof options)) ‖ SHA-256(JCS(document)).
    /// The library refuses to create these proofs, so this is what another implementation could emit.
    /// </summary>
    private JsonObject HandSign(string documentJson, KeyPair key, string member, string value)
    {
        var proof = new JsonObject
        {
            ["type"] = "DataIntegrityProof",
            ["cryptosuite"] = EddsaJcs2022Cryptosuite.CryptosuiteName,
            ["verificationMethod"] = $"did:key:{key.MultibasePublicKey}#{key.MultibasePublicKey}",
            ["proofPurpose"] = "assertionMethod",
            [member] = value,
        };
        using var options = JsonDocument.Parse(proof.ToJsonString());
        using var document = JsonDocument.Parse(documentJson);
        byte[] hashData =
        [
            .. SHA256.HashData(JcsCanonicalizer.Canonicalize(options.RootElement)),
            .. SHA256.HashData(JcsCanonicalizer.Canonicalize(document.RootElement)),
        ];
        proof["proofValue"] = Multibase.Encode(
            _crypto.Sign(KeyType.Ed25519, key.PrivateKey, hashData), MultibaseEncoding.Base58Btc);
        return proof;
    }
}
