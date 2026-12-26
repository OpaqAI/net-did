using System.Text;
using System.Text.Json.Nodes;
using AwesomeAssertions;
using NetCrypto;
using NetDid.Method.WebVh;

namespace NetDid.Method.WebVh.Tests;

/// <summary>
/// Through 2.1.0, DataProofsDotnet verified a re-serialization of its proof model, which drops a
/// <c>null</c> member (OpaqAI/dataproofs-dotnet#100), so a JSON <c>null</c> could be added to any
/// modeled proof member without the key and the proof still verified. A conforming eddsa-jcs-2022
/// verifier hashes the proof as received and rejects it. NetDid republished such proofs verbatim on
/// Update, so anyone able to alter a served did.jsonl could make the next published log unresolvable
/// elsewhere. Data Integrity gives each of these members a non-null type, so NetDid refuses a
/// <c>null</c> at its parse boundary, for log-entry proofs and witness proofs. DataProofsDotnet 3.0.0
/// refuses it too, which <see cref="Issue166DataProofs3Tests"/> pins.
/// </summary>
public class NullProofMemberTests
{
    private readonly AutoAdvanceTimeProvider _clock = new(
        WebVhTimestamp.TruncateToWholeSecond(DateTimeOffset.UtcNow));

    private static string FixturePath(string name) => Path.Combine(AppContext.BaseDirectory, "Fixtures", name);

    public static TheoryData<string> OptionalModeledMembers =>
        ["id", "created", "expires", "challenge", "domain", "nonce", "previousProof", "@context"];

    private static ISigner NewSigner()
        => new KeyPairSigner(new DefaultKeyGenerator().Generate(KeyType.Ed25519), new DefaultCryptoProvider());

    /// <summary>Sets <paramref name="member"/> to JSON null in the first proof of every entry line.</summary>
    private static string InjectNullIntoLog(string log, string member)
        => string.Join("\n", log.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line =>
        {
            var entry = JsonNode.Parse(line)!.AsObject();
            var proof = entry["proof"] is JsonArray array ? array[0]!.AsObject() : entry["proof"]!.AsObject();
            proof[member] = null;
            return entry.ToJsonString();
        })) + "\n";

    private async Task<(DidWebVhMethod Method, MockWebVhHttpClient Http, string Did, string Log, ISigner Signer)> CreateAsync()
    {
        var http = new MockWebVhHttpClient();
        var method = new DidWebVhMethod(http) { Clock = _clock };
        var signer = NewSigner();
        var created = await method.CreateAsync(new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = signer });
        return (method, http, created.Did.Value, (string)created.Artifacts![DidWebVhArtifacts.DidJsonl], signer);
    }

    [Theory]
    [MemberData(nameof(OptionalModeledMembers))]
    public async Task LogProof_NullModeledMember_ResolvesInvalidDidLog(string member)
    {
        var (method, http, did, log, _) = await CreateAsync();
        http.SetLogResponse(DidUrlMapper.MapToLogUrl(did), Encoding.UTF8.GetBytes(log));
        (await method.ResolveAsync(did)).ResolutionMetadata.Error.Should().BeNull("the untouched log is the control");

        http.SetLogResponse(DidUrlMapper.MapToLogUrl(did), Encoding.UTF8.GetBytes(InjectNullIntoLog(log, member)));
        var resolved = await method.ResolveAsync(did);

        resolved.ResolutionMetadata.Error.Should().Be("invalidDidLog");
    }

    public static MatrixTheoryData<bool, string> WritesAndMembers
        => new([false, true], [.. OptionalModeledMembers.Select(row => row.Data)]);

    /// <summary>
    /// Pins NetDid's own check for every member. Since DataProofsDotnet 3.0.0 the pipeline refuses
    /// these nulls too, so the resolution error alone no longer shows which check ran.
    /// </summary>
    [Theory]
    [MemberData(nameof(WritesAndMembers))]
    public async Task UpdateOrDeactivate_LogWithNullProofMember_ThrowsAndRepublishesNothing(
        bool deactivate, string member)
    {
        var (method, _, did, log, signer) = await CreateAsync();
        var injected = Encoding.UTF8.GetBytes(InjectNullIntoLog(log, member));

        Func<Task> act = deactivate
            ? () => method.DeactivateAsync(did, new DidWebVhDeactivateOptions { CurrentLogContent = injected, SigningKey = signer })
            : () => method.UpdateAsync(did, new DidWebVhUpdateOptions { CurrentLogContent = injected, SigningKey = signer });

        // A malformed proof in CurrentLogContent is FormatException, the parse-boundary contract
        // Update and Deactivate already have (issue #101), so nothing is signed or republished.
        await act.Should().ThrowAsync<FormatException>().WithMessage($"*'{member}' must not be null*");
    }

    /// <summary>The same for a supplied witness file, which NetDid would otherwise republish.</summary>
    [Theory]
    [MemberData(nameof(WritesAndMembers))]
    public async Task UpdateOrDeactivate_WitnessContentWithNullProofMember_Throws(bool deactivate, string member)
    {
        var witness = File.ReadAllText(FixturePath("issue135-witness-threshold-ts-did-witness.json"));
        var file = JsonNode.Parse(witness)!.AsArray();
        file[0]!["proof"]![0]!.AsObject()[member] = null;

        (await Record.ExceptionAsync(() => WriteAsync(witness))).Should().BeNull("the untouched file is the control");
        (await Record.ExceptionAsync(() => WriteAsync(file.ToJsonString()))).Should().BeOfType<ArgumentException>()
            .Which.ParamName.Should().Be("CurrentWitnessContent");

        async Task WriteAsync(string witnessContent)
        {
            var (method, _, did, log, signer) = await CreateAsync();
            var (logBytes, witnessBytes) = (Encoding.UTF8.GetBytes(log), Encoding.UTF8.GetBytes(witnessContent));
            if (deactivate)
                await method.DeactivateAsync(did, new DidWebVhDeactivateOptions
                {
                    CurrentLogContent = logBytes, CurrentWitnessContent = witnessBytes, SigningKey = signer
                });
            else
                await method.UpdateAsync(did, new DidWebVhUpdateOptions
                {
                    CurrentLogContent = logBytes, CurrentWitnessContent = witnessBytes, SigningKey = signer
                });
        }
    }

    [Theory]
    [MemberData(nameof(OptionalModeledMembers))]
    public async Task WitnessProof_NullModeledMember_FailsWitnessValidation(string member)
    {
        var log = File.ReadAllText(FixturePath("issue135-witness-threshold-ts-did.jsonl"));
        var witness = File.ReadAllText(FixturePath("issue135-witness-threshold-ts-did-witness.json"));
        var did = JsonNode.Parse(log.Split('\n')[0])!["state"]!["id"]!.GetValue<string>();
        var http = new MockWebVhHttpClient();
        http.SetLogResponse(DidUrlMapper.MapToLogUrl(did), Encoding.UTF8.GetBytes(log));
        http.SetWitnessResponse(DidUrlMapper.MapToWitnessUrl(did), Encoding.UTF8.GetBytes(witness));
        var method = new DidWebVhMethod(http);
        (await method.ResolveAsync(did)).ResolutionMetadata.Error.Should().BeNull("the untouched fixture is the control");

        var file = JsonNode.Parse(witness)!.AsArray();
        foreach (var entry in file)
            foreach (var proof in entry!["proof"]!.AsArray())
                proof!.AsObject()[member] = null;
        http.SetWitnessResponse(DidUrlMapper.MapToWitnessUrl(did), Encoding.UTF8.GetBytes(file.ToJsonString()));
        var resolved = await method.ResolveAsync(did);

        // A malformed witness proof makes did-witness.json fail to parse, as other malformed witness
        // proofs already do, so the approvals in it cannot meet the threshold.
        resolved.ResolutionMetadata.Error.Should().Be("witnessValidationFailed");
        resolved.DidDocument.Should().BeNull();
    }

    /// <summary>
    /// One null-member proof fails the whole witness file, even beside a valid approval for the same
    /// version. This is the existing strict-parse rule for a malformed witness proof (round-6 review
    /// pinned the behavior and corrected the CHANGELOG, which said such a proof "does not count").
    /// </summary>
    [Fact]
    public async Task WitnessFile_NullMemberProofBesideAValidOne_FailsWitnessValidation()
    {
        var log = File.ReadAllText(FixturePath("issue135-witness-threshold-ts-did.jsonl"));
        var witness = File.ReadAllText(FixturePath("issue135-witness-threshold-ts-did-witness.json"));
        var did = JsonNode.Parse(log.Split('\n')[0])!["state"]!["id"]!.GetValue<string>();
        var http = new MockWebVhHttpClient();
        http.SetLogResponse(DidUrlMapper.MapToLogUrl(did), Encoding.UTF8.GetBytes(log));
        var file = JsonNode.Parse(witness)!.AsArray();
        var extra = file[0]!.DeepClone().AsObject();
        extra["proof"]![0]!.AsObject()["expires"] = null;
        file.Add(extra);
        http.SetWitnessResponse(DidUrlMapper.MapToWitnessUrl(did), Encoding.UTF8.GetBytes(file.ToJsonString()));

        var resolved = await new DidWebVhMethod(http).ResolveAsync(did);

        resolved.ResolutionMetadata.Error.Should().Be("witnessValidationFailed");
    }
}
