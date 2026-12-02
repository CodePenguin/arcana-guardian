using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;

namespace ArcanaGuardian.Tests;

internal static class BrowserHttpsTests
{
    internal static async Task Run(Action<bool, string> check)
    {
        string folder = Directory.CreateTempSubdirectory("ag-browser-https-test-").FullName;
        var trust = new TestTrust();
        var certificates = new BrowserCertificates(folder, trust);
        void Run(string action, TextWriter? output = null) =>
            certificates.Run(action, false, OperatingSystem.IsLinux() ? folder : null, null, output ?? TextWriter.Null);

        try
        {
            check(Refused(() => Open(certificates)), "browser HTTPS: missing configuration fails closed");
            Run("prepare");
            check(trust.Installed.Count == 0 && Refused(() => Open(certificates)),
                "browser HTTPS: preparation never installs trust or makes the listener usable");
            Run("setup");
            using var original = certificates.Open();
            BrowserCertificate.Validate(original, DateTimeOffset.UtcNow);
            string originalId = BrowserCertificate.Digest(original);
            check(original.HasPrivateKey && original.MatchesHostname(BrowserAddress.Host) &&
                !original.MatchesHostname("localhost"), "browser HTTPS: exact hostname and private key");
            if (OperatingSystem.IsWindows())
            {
                using var key = original.GetECDsaPrivateKey() as ECDsaCng;
                check(key?.Key.ExportPolicy == CngExportPolicies.None && key.Key.KeyName is not null,
                    "browser HTTPS: Windows private key is named and non-exportable");
            }
            else
            {
                string file = Directory.GetFiles(Path.Combine(folder, "browser-https"), "*.key").Single();
                check(File.GetUnixFileMode(file) == (UnixFileMode.UserRead | UnixFileMode.UserWrite),
                    "browser HTTPS: Unix private key is owner-only");
            }

            Run("setup");
            using var same = new BrowserCertificates(folder, trust).Open();
            check(BrowserCertificate.Digest(same) == originalId && trust.Installed.SetEquals([originalId]),
                "browser HTTPS: idempotent setup and persisted identity");
            using var status = new StringWriter();
            Run("status", status);
            check(status.ToString().Contains(originalId, StringComparison.Ordinal) &&
                status.ToString().Contains("trusted", StringComparison.Ordinal), "browser HTTPS: reports exact trust state");

            using (certificates.OpenListener())
            {
                check(Refused(() => Run("replace")), "browser HTTPS: running authority prevents trust replacement");
            }

            trust.FailInstall = true;
            check(Refused(() => Run("replace")), "browser HTTPS: interrupted installation is reported");
            using var stillOriginal = certificates.Open();
            check(BrowserCertificate.Digest(stillOriginal) == originalId, "browser HTTPS: failed install keeps original active");

            trust.FailInstall = false;
            trust.FailRemove = true;
            check(Refused(() => Run("replace")), "browser HTTPS: interrupted obsolete-trust removal is reported");
            using var replacement = certificates.Open();
            string replacementId = BrowserCertificate.Digest(replacement);
            check(replacementId != originalId &&
                !replacement.PublicKey.ExportSubjectPublicKeyInfo().SequenceEqual(original.PublicKey.ExportSubjectPublicKeyInfo()) &&
                !replacement.SubjectName.RawData.SequenceEqual(original.SubjectName.RawData) &&
                trust.Installed.SetEquals([originalId, replacementId]),
                "browser HTTPS: replacement uses a fresh key, with original pending cleanup");
            trust.FailRemove = false;
            trust.Unrelated.Add("unrelated");
            Run("setup");
            check(trust.Installed.SetEquals([replacementId, "unrelated"]),
                "browser HTTPS: retry removes only recorded obsolete trust without replacing the active leaf");

            string path = Directory.GetFiles(Path.Combine(folder, "browser-https"), "*.cer").Single();
            File.WriteAllBytes(path, original.RawData);
            check(Refused(() => Open(certificates)), "browser HTTPS: a substituted valid certificate is refused");
            File.WriteAllText(path, "invalid certificate");
            check(Refused(() => Open(certificates)), "browser HTTPS: malformed certificate refused");
            File.Delete(path);
            check(Refused(() => Open(certificates)), "browser HTTPS: missing recorded certificate refused");
            Run("setup");
            check(File.ReadAllBytes(path).SequenceEqual(replacement.RawData), "browser HTTPS: setup restores exact missing public DER");
            check(Refused(() => BrowserCertificate.Validate(replacement, DateTimeOffset.UtcNow.AddYears(11))),
                "browser HTTPS: expired certificate rejected");

            await ListenerAsync(folder, trust, replacement, original, check);
            Run("remove");
            Run("remove");
            check(trust.Installed.SetEquals(["unrelated"]) && Refused(() => Open(certificates)),
                "browser HTTPS: idempotent removal leaves unrelated trust alone and disables startup");
        }
        finally
        {
            trust.FailInstall = trust.FailRemove = false;
            Run("remove");
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            Directory.Delete(folder, true);
        }
    }

    internal static void RunTrustRemediation(Action<bool, string> check)
    {
        string folder = Directory.CreateTempSubdirectory("ag-browser-trust-test-").FullName;
        var trust = new TestTrust();
        var certificates = new BrowserCertificates(folder, trust);
        void Run(string action, TextWriter? output = null) =>
            certificates.Run(action, false, OperatingSystem.IsLinux() ? folder : null, null, output ?? TextWriter.Null);

        try
        {
            Run("setup");
            using var active = certificates.Open();
            string digest = BrowserCertificate.Digest(active);
            TrustTarget primary = JournalTargets(folder)[0];
            var extra = new TrustTarget("chromium", Path.Combine(folder, "second-profile"));
            InjectTarget(folder, extra);

            trust.FailInstallTarget = extra.ToString();
            check(Refused(() => Run("setup")),
                "browser HTTPS: a partially failed multi-target install is reported");
            using (var incomplete = new StringWriter())
            {
                Run("status", incomplete);
                check(incomplete.ToString().Contains("Action: trust incomplete", StringComparison.Ordinal),
                    "browser HTTPS: status marks the interrupted target set incomplete");
            }
            using (var stillActive = certificates.Open())
            {
                check(BrowserCertificate.Digest(stillActive) == digest,
                    "browser HTTPS: partial install never replaces the active certificate");
            }

            using (var status = new StringWriter())
            {
                Run("status", status);
                check(status.ToString().Contains("install confirmed", StringComparison.Ordinal) &&
                    status.ToString().Contains("install not confirmed", StringComparison.Ordinal),
                    "browser HTTPS: status distinguishes confirmed from intended-only trust targets");
            }

            trust.FailInstallTarget = null;
            Run("setup");
            check(trust.Contains(primary, active, CertificatePath(folder, active)) &&
                trust.Contains(extra, active, CertificatePath(folder, active)),
                "browser HTTPS: retry confirms every target idempotently");
            using (var status = new StringWriter())
            {
                Run("status", status);
                check(!status.ToString().Contains("Action: trust incomplete", StringComparison.Ordinal),
                    "browser HTTPS: status is complete only after all trust installs succeed");
            }

            trust.Withdraw(extra, active);
            using (var stillTrusted = certificates.Open())
            {
                check(BrowserCertificate.Digest(stillTrusted) == digest,
                    "browser HTTPS: one unavailable browser profile does not disable the authority");
            }

            trust.Withdraw(primary, active);
            string trustFailure = Message(() => Open(certificates));
            check(trustFailure.Contains("trust target currently trusts", StringComparison.Ordinal) &&
                !trustFailure.Contains("integrity checks", StringComparison.Ordinal),
                "browser HTTPS: external trust removal fails closed with a trust-specific diagnostic");
            check(Refused(() => { using var lease = certificates.OpenListener(); }),
                "browser HTTPS: the listener lease also refuses externally untrusted certificates");

            Run("setup");
            check(!Refused(() => Open(certificates)), "browser HTTPS: setup restores withdrawn trust");

            trust.UnavailableTargets.Add(extra.ToString());
            using (var unavailableOptional = certificates.Open())
            {
                check(BrowserCertificate.Digest(unavailableOptional) == digest,
                    "browser HTTPS: an unavailable optional target does not disable the authority");
            }

            trust.UnavailableTargets.Add(primary.ToString());
            check(Message(() => Open(certificates)).Contains("Trust checks reported", StringComparison.Ordinal),
                "browser HTTPS: unavailable trust targets are reported when no target can be verified");
            trust.UnavailableTargets.Clear();

            string path = CertificatePath(folder, active);
            File.WriteAllText(path, "invalid certificate");
            check(Message(() => Open(certificates)).Contains("integrity checks", StringComparison.Ordinal),
                "browser HTTPS: malformed certificate integrity failure is distinct from trust unavailability");
            File.Delete(path);
            check(Message(() => Open(certificates)).Contains("integrity checks", StringComparison.Ordinal),
                "browser HTTPS: missing recorded certificate integrity failure is distinct from trust unavailability");
            Run("setup");

            trust.Unrelated.Add("unrelated-certificate");
            if (OperatingSystem.IsWindows())
            {
                trust.MachineWideDigest = digest;
                check(Refused(() => Run("remove")),
                    "browser HTTPS: cleanup refuses when the exact certificate remains machine-wide trusted");
                check(JsonNode.Parse(File.ReadAllText(Path.Combine(folder, "browser-https", "state.json")))!
                        .AsObject()["Retired"]!.AsArray().Count == 1,
                    "browser HTTPS: blocked machine-wide cleanup retains retry information");
                trust.MachineWideDigest = null;
            }
            else
            {
                Console.WriteLine("  SKIP browser HTTPS LocalMachine Root cleanup checks: Windows-only store");
            }

            Run("remove");
            check(trust.Installed.SetEquals(["unrelated-certificate"]),
                "browser HTTPS: retried cleanup removes only exact registered trust and preserves unrelated trust");
            string browserDirectory = Path.Combine(folder, "browser-https");
            check(Directory.GetFiles(browserDirectory, "*.cer").Length == 0 &&
                Directory.GetFiles(browserDirectory, "*.key").Length == 0,
                "browser HTTPS: exact certificate DER and private key are removed after cleanup");
        }
        finally
        {
            trust.FailInstall = trust.FailRemove = false;
            trust.MachineWideDigest = null;
            try { Run("remove"); } catch { }
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            Directory.Delete(folder, true);
        }
    }

    internal static void RunRemoteListenerSeparation(Action<bool, string> check)
    {
        if (PlatformSkip.NoServerTls13("browser HTTPS remote listener separation"))
        {
            return;
        }

        string folder = Directory.CreateTempSubdirectory("ag-browser-remote-test-").FullName;
        try
        {
            using var machine = new SoftwareSigningKey();
            using var authority = new SoftwareSigningKey();
            using var deployment = LocalDeployment.Create(folder, machine, _ => authority, "browser-https-remote");
            var state = StateDatabase.InFolder(folder);
            string fingerprint = MachineCertificates.FingerprintOf(deployment.IdentityCertificate)!;
            var remote = new RemoteAuthority(
                new RemoteAuthorityConfig("https://127.0.0.1:1/", fingerprint, deployment.IdentityCertificate),
                deployment.Tls,
                deployment.HostConfig)
            {
                Retries = 1,
                RetryPause = TimeSpan.FromMilliseconds(10),
            };
            deployment.UseRemote(remote);

            using var service = HostService.Start(new HostServiceOptions
            {
                State = state,
                Store = new SecretStore(state),
                Deployment = deployment,
                CommandLineEndpoint = HostServiceTests.Rig.TestEndpoint(),
                Port = 0,
            });
            bool browserTcp = service.BrowserListenerAddresses.Any(address =>
                Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) &&
                (uri.Scheme == "https" || uri.Host is "127.0.0.1" or "[::1]" or "localhost"));
            check(!browserTcp && service.Port == 0,
                "browser HTTPS: a non-authority host exposes no browser TCP listener (" +
                string.Join(", ", service.BrowserListenerAddresses) + ")");
            check(Refused(() => HostService.Start(new HostServiceOptions
            {
                State = state,
                Store = new SecretStore(state),
                Deployment = deployment,
                Port = 0,
            })),
                "browser HTTPS: a remote host without local IPC cannot start");

            var flag = typeof(HostServiceOptions).GetProperty("HttpBrowserFixture",
                BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
            check(flag?.SetMethod is { IsAssembly: true, IsPublic: false },
                "browser HTTPS: the HTTP browser fixture is an internal test-only option");
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            Directory.Delete(folder, true);
        }
    }

    /// <summary>A real NSS database: the exact certificate is found by its DER under any nickname, and nothing else is touched.</summary>
    internal static void RunNssIdentity(Action<bool, string> check)
    {
        if (!OperatingSystem.IsLinux() || !CertutilAvailable())
        {
            Console.WriteLine("  SKIP browser HTTPS NSS identity checks: needs Linux and NSS certutil");
            return;
        }

        string folder = Directory.CreateTempSubdirectory("ag-nss-test-").FullName;
        try
        {
            string database = Path.Combine(folder, "nssdb");
            Directory.CreateDirectory(database);
            Certutil(database, "-N", "--empty-password");
            var target = new TrustTarget("chromium", database);
            var trust = new BrowserTrust();
            string Write(X509Certificate2 certificate, string name)
            {
                string path = Path.Combine(folder, name + ".cer");
                File.WriteAllBytes(path, certificate.RawData);
                return path;
            }

            X509Certificate2 Make()
            {
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                using var made = BrowserCertificate.Create(key, DateTimeOffset.UtcNow, Guid.NewGuid());
                return X509CertificateLoader.LoadCertificate(made.RawData);
            }

            using var exact = Make();
            using var lookalike = Make();
            using var squatter = Make();
            string exactPath = Write(exact, "exact"), lookalikePath = Write(lookalike, "lookalike"), squatterPath = Write(squatter, "squatter");

            Certutil(database, "-A", "-n", "somebody else's cert", "-t", "C,,", "-i", lookalikePath);
            check(!trust.Present(target, exact, exactPath) && !trust.Contains(target, exact, exactPath),
                "NSS identity: an unrelated certificate with another nickname is not the exact certificate");

            trust.Install(target, exact, exactPath, false, TextWriter.Null);
            check(trust.Present(target, exact, exactPath) && trust.Contains(target, exact, exactPath),
                "NSS identity: installation by the application is found and trusted");
            trust.Remove(target, exact, exactPath, false, TextWriter.Null);
            check(!trust.Present(target, exact, exactPath) && Listing(database).Contains("somebody else's cert", StringComparison.Ordinal),
                "NSS identity: removal deletes only the exact certificate and keeps an unrelated one");

            // A manual import under a nickname of the user's choosing, with different trust settings.
            Certutil(database, "-A", "-n", "arcana manual import", "-t", "C,,", "-i", exactPath);
            check(trust.Present(target, exact, exactPath) && !trust.Contains(target, exact, exactPath),
                "NSS identity: a manual import under another nickname is present, and its trust flags are judged separately");
            trust.Install(target, exact, exactPath, false, TextWriter.Null);
            check(trust.Contains(target, exact, exactPath) && Listing(database).Split('\n').Count(line => line.StartsWith("arcana", StringComparison.Ordinal)) == 1,
                "NSS identity: installing over a manual import fixes its trust without a duplicate entry");
            trust.Remove(target, exact, exactPath, false, TextWriter.Null);
            check(!trust.Present(target, exact, exactPath) && Listing(database).Contains("somebody else's cert", StringComparison.Ordinal),
                "NSS identity: removal finds the exact certificate under a manual nickname and spares unrelated entries");

            // A renamed entry: the same bytes re-imported under a different name after the application's own entry was removed.
            trust.Install(target, exact, exactPath, false, TextWriter.Null);
            Certutil(database, "-D", "-n", "arcana-guardian-browser-" + BrowserCertificate.Digest(exact)[..40]);
            Certutil(database, "-A", "-n", "renamed", "-t", "P,,", "-i", exactPath);
            check(trust.Present(target, exact, exactPath) && trust.Contains(target, exact, exactPath),
                "NSS identity: a renamed entry is still the exact certificate");
            trust.Remove(target, exact, exactPath, false, TextWriter.Null);
            check(!trust.Present(target, exact, exactPath), "NSS identity: cleanup removes the renamed entry");

            // The nickname the application owns holding other bytes is refused, never overwritten.
            Certutil(database, "-A", "-n", "arcana-guardian-browser-" + BrowserCertificate.Digest(exact)[..40], "-t", "C,,", "-i", squatterPath);
            check(Refused(() => trust.Present(target, exact, exactPath)) && Listing(database).Contains("arcana-guardian-browser-", StringComparison.Ordinal),
                "NSS identity: an owned nickname holding different bytes is refused and left alone");
        }
        finally
        {
            Directory.Delete(folder, true);
        }

        static bool CertutilAvailable()
        {
            try
            {
                using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("certutil", "-H")
                { RedirectStandardOutput = true, RedirectStandardError = true });
                process!.StandardOutput.ReadToEnd();
                process.WaitForExit();
                return true;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                return false;
            }
        }

        static string Listing(string database) => Certutil(database, "-L");

        static string Certutil(string database, params string[] args)
        {
            var start = new System.Diagnostics.ProcessStartInfo("certutil") { RedirectStandardOutput = true, RedirectStandardError = true };
            start.ArgumentList.Add("-d");
            start.ArgumentList.Add("sql:" + database);
            foreach (string arg in args) start.ArgumentList.Add(arg);
            using var process = System.Diagnostics.Process.Start(start)!;
            string output = process.StandardOutput.ReadToEnd();
            string error = process.StandardError.ReadToEnd();
            process.WaitForExit();
            if (process.ExitCode != 0) throw new InvalidOperationException("certutil " + string.Join(' ', args) + " failed: " + error);
            return output;
        }
    }

    /// <summary>Real filesystem checks: only a listable, non-empty parent that lacks the exact name proves a profile is gone.</summary>
    internal static void RunProfileDetection(Action<bool, string> check)
    {
        string folder = Directory.CreateTempSubdirectory("ag-profile-test-").FullName;
        try
        {
            string parent = Path.Combine(folder, "profiles");
            Directory.CreateDirectory(Path.Combine(parent, "other"));
            string profile = Path.Combine(parent, "main");
            check(BrowserTrust.ProfilePositivelyAbsent(profile),
                "profile detection: a missing name in a populated, listable parent is absent");
            check(new BrowserTrust().ProfileGone(new TrustTarget("chromium", profile)) &&
                !new BrowserTrust().ProfileGone(new TrustTarget("windows", "")),
                "profile detection: only NSS profile targets can be gone");

            Directory.CreateDirectory(profile);
            check(!BrowserTrust.ProfilePositivelyAbsent(profile), "profile detection: an existing profile is not absent");
            check(!BrowserTrust.ProfilePositivelyAbsent(profile + Path.DirectorySeparatorChar),
                "profile detection: a trailing separator does not change an existing profile");
            Directory.Delete(profile);

            string emptyParent = Path.Combine(folder, "empty-mount");
            Directory.CreateDirectory(emptyParent);
            check(!BrowserTrust.ProfilePositivelyAbsent(Path.Combine(emptyParent, "main")),
                "profile detection: an empty parent could be an unmounted volume, so it proves nothing");
            check(!BrowserTrust.ProfilePositivelyAbsent(Path.Combine(folder, "no-such-parent", "main")),
                "profile detection: a missing parent proves nothing");

            File.WriteAllText(Path.Combine(parent, "main"), "not a directory");
            check(!BrowserTrust.ProfilePositivelyAbsent(profile), "profile detection: a file at the profile path is not absence");
            File.Delete(Path.Combine(parent, "main"));

            try
            {
                Directory.CreateSymbolicLink(profile, Path.Combine(folder, "vanished-target"));
                check(!BrowserTrust.ProfilePositivelyAbsent(profile), "profile detection: a broken link is not absence");
                if (OperatingSystem.IsWindows()) Directory.Delete(profile); else File.Delete(profile);

                string brokenAncestor = Path.Combine(folder, "moved-home");
                Directory.CreateSymbolicLink(brokenAncestor, Path.Combine(folder, "unmounted-volume"));
                check(!BrowserTrust.ProfilePositivelyAbsent(Path.Combine(brokenAncestor, "profiles", "main")),
                    "profile detection: a profile under a broken ancestor link is not absence");
                if (OperatingSystem.IsWindows()) Directory.Delete(brokenAncestor); else File.Delete(brokenAncestor);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                Console.WriteLine("  SKIP profile detection broken link check: symbolic links are not permitted here (" + error.GetType().Name + ": " + error.Message + ")");
            }

            if (!OperatingSystem.IsWindows() && Environment.UserName != "root")
            {
                string denied = Path.Combine(folder, "denied");
                Directory.CreateDirectory(Path.Combine(denied, "other"));
                File.SetUnixFileMode(denied, UnixFileMode.None);
                try
                {
                    check(!BrowserTrust.ProfilePositivelyAbsent(Path.Combine(denied, "main")),
                        "profile detection: a parent that cannot be listed is not proof of absence");
                }
                finally
                {
                    File.SetUnixFileMode(denied, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                }
            }
            else
            {
                Console.WriteLine("  SKIP profile detection access denied check: needs a non-root Unix user");
            }
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }

    internal static void RunLifecycleHardening(Action<bool, string> check)
    {
        string folder = Directory.CreateTempSubdirectory("ag-browser-lifecycle-test-").FullName;
        var trust = new TestTrust();
        var certificates = new BrowserCertificates(folder, trust);
        string Run(string action, string? chromium = null)
        {
            using var output = new StringWriter();
            certificates.Run(action, false, chromium ?? (OperatingSystem.IsLinux() ? folder : null), null, output);
            return output.ToString();
        }

        string Status()
        {
            using var output = new StringWriter();
            certificates.Run("status", false, null, null, output);
            return output.ToString();
        }

        try
        {
            // A crash after the OS trusts the leaf but before the journal records confirmation must not hide that target from cleanup.
            Run("setup");
            using var first = certificates.Open();
            var second = new TrustTarget("chromium", Path.Combine(folder, "second-profile"));
            InjectTarget(folder, second);
            trust.CrashAfterInstallTarget = second.ToString();
            check(Refused(() => Run("setup")), "browser HTTPS lifecycle: setup interrupted after a trust install is reported");
            check(trust.Contains(second, first, "") && !JournalConfirmed(folder, "Active").Contains(second),
                "browser HTTPS lifecycle: the interrupted install is trusted but unconfirmed in the journal");
            trust.CrashAfterInstallTarget = null;
            trust.Unrelated.Add("unrelated");
            Run("remove");
            check(trust.Installed.SetEquals(["unrelated"]),
                "browser HTTPS lifecycle: cleanup also removes trust that was installed but never confirmed");

            // The same interruption during replacement.
            Run("setup");
            using var active = certificates.Open();
            InjectTarget(folder, second);
            trust.CrashAfterInstallTarget = second.ToString();
            check(Refused(() => Run("replace")), "browser HTTPS lifecycle: replacement interrupted after a trust install is reported");
            trust.CrashAfterInstallTarget = null;
            Run("remove");
            check(trust.Installed.SetEquals(["unrelated"]) && Directory.GetFiles(Path.Combine(folder, "browser-https"), "*.cer").Length == 0,
                "browser HTTPS lifecycle: removal cleans the active and interrupted pending generations");

            // Manual trust installed after prepare and before setup is still tracked.
            Run("prepare");
            using (var prepared = certificates.OpenPreparedForTest())
            {
                TrustTarget[] intended = JournalTargets(folder, "Pending");
                check(intended.Length != 0, "browser HTTPS lifecycle: prepare records the intended trust destinations");
                foreach (TrustTarget target in intended) trust.Plant(target, prepared);
                check(trust.Installed.Count > 1, "browser HTTPS lifecycle: the prepared certificate was imported by hand");
            }

            Run("remove");
            check(trust.Installed.SetEquals(["unrelated"]),
                "browser HTTPS lifecycle: removal without setup cleans manually imported trust");

            Run("setup");
            Run("prepare-replacement");
            using (var prepared = certificates.OpenPreparedForTest())
            {
                foreach (TrustTarget target in JournalTargets(folder, "Pending")) trust.Plant(target, prepared);
            }

            string pendingStatus = Status();
            check(pendingStatus.Contains("Pending replacement", StringComparison.Ordinal) &&
                pendingStatus.Contains("installation pending", StringComparison.Ordinal),
                "browser HTTPS lifecycle: status identifies a pending replacement and its next step");
            Run("remove");
            check(trust.Installed.SetEquals(["unrelated"]),
                "browser HTTPS lifecycle: an abandoned prepared replacement is cleaned up");

            Run("setup");
            string healthy = Status();
            check(healthy.Contains("Integrity: ok", StringComparison.Ordinal) &&
                healthy.Contains("Private key: available", StringComparison.Ordinal) &&
                !healthy.Contains("Action:", StringComparison.Ordinal),
                "browser HTTPS lifecycle: healthy status reports integrity, key and trust without actions");
            trust.FailRemove = true;
            check(Refused(() => Run("replace")), "browser HTTPS lifecycle: failed cleanup is reported");
            trust.FailRemove = false;
            string retired = Status();
            check(retired.Contains("Retired, cleanup pending", StringComparison.Ordinal) &&
                retired.Contains("Action: cleanup pending", StringComparison.Ordinal),
                "browser HTTPS lifecycle: retired generations get cleanup guidance");
            Run("replace");
            check(!Status().Contains("Retired", StringComparison.Ordinal), "browser HTTPS lifecycle: cleanup finishes retired generations");

            if (!OperatingSystem.IsWindows())
            {
                File.Delete(Directory.GetFiles(Path.Combine(folder, "browser-https"), "*.key").Single());
                string noKey = Status();
                check(noKey.Contains("Private key: unavailable", StringComparison.Ordinal) &&
                    noKey.Contains("listener cannot start", StringComparison.Ordinal) && Refused(() => Open(certificates)),
                    "browser HTTPS lifecycle: status reports a missing private key as the listener would see it");
            }
            else
            {
                Console.WriteLine("  SKIP browser HTTPS private key status check: CNG keys are not file backed");
            }

            string orphan = Directory.GetFiles(Path.Combine(folder, "browser-https"), "*.cer").Single() + ".new";
            File.WriteAllBytes(orphan, [1, 2, 3]);
            Run("remove");
            check(Directory.GetFiles(Path.Combine(folder, "browser-https"), "*.new").Length == 0,
                "browser HTTPS lifecycle: an interrupted certificate write leaves no orphan after cleanup");

            // An abandoned profile must not block replacement forever, but only a provably gone one may be retired.
            Run("setup");
            using var current = certificates.Open();
            var abandoned = new TrustTarget("chromium", Path.Combine(folder, "abandoned-profile"));
            InjectTarget(folder, abandoned);
            trust.UnavailableTargets.Add(abandoned.ToString());
            check(Refused(() => Run("replace")), "browser HTTPS lifecycle: an unavailable profile blocks replacement (reproduced)");
            check(Refused(() => Run("retire-target", abandoned.Path)) && JournalTargets(folder).Contains(abandoned),
                "browser HTTPS lifecycle: a temporarily inaccessible profile cannot be retired and keeps its obligation");
            trust.MakeAvailable(abandoned);
            trust.Plant(abandoned, current);
            check(Refused(() => Run("retire-target", abandoned.Path)) && JournalTargets(folder).Contains(abandoned),
                "browser HTTPS lifecycle: a profile that still trusts the certificate cannot be retired");
            trust.Withdraw(abandoned, current);
            trust.UnavailableTargets.Add(abandoned.ToString());
            trust.GoneTargets.Add(abandoned.ToString());
            Run("retire-target", abandoned.Path);
            check(!JournalTargets(folder).Contains(abandoned),
                "browser HTTPS lifecycle: a confirmed deleted profile can be retired explicitly");
            Run("replace");
            check(!Refused(() => Open(certificates)), "browser HTTPS lifecycle: replacement succeeds once the abandoned profile is retired");
            check(Refused(() => certificates.Run("retire-target", false, null, null, TextWriter.Null)),
                "browser HTTPS lifecycle: retire-target requires an explicit profile");

            // Exact certificate presence is not effective trust: changed NSS trust flags must not make a profile look clean.
            using var activeNow = certificates.Open();
            var flagged = new TrustTarget("chromium", Path.Combine(folder, "flagged-profile"));
            InjectTarget(folder, flagged);
            trust.Plant(flagged, activeNow);
            trust.BrokenFlagTargets.Add(flagged.ToString());
            check(!trust.Contains(flagged, activeNow, "") && trust.Present(flagged, activeNow, ""),
                "browser HTTPS lifecycle: the test store separates presence from effective trust");
            check(Refused(() => Run("retire-target", flagged.Path)) && JournalTargets(folder).Contains(flagged),
                "browser HTTPS lifecycle: a certificate with changed trust flags is still present and cannot be retired");
            string flaggedStatus = Status();
            check(flaggedStatus.Contains("present, but its trust settings are not as expected", StringComparison.Ordinal),
                "browser HTTPS lifecycle: status reports present-but-untrusted separately from absent");
            trust.BrokenFlagTargets.Clear();
            trust.Withdraw(flagged, activeNow);
            trust.GoneTargets.Add(flagged.ToString());
            trust.UnavailableTargets.Add(flagged.ToString());
            Run("retire-target", flagged.Path);
            trust.UnavailableTargets.Clear();
            
            // Preparation must record its destinations: replacement inherits the active targets.
            var inherited = new TrustTarget("chromium", Path.Combine(folder, "inherited-profile"));
            InjectTarget(folder, inherited);
            Run("prepare-replacement");
            check(JournalTargets(folder, "Pending").Contains(inherited),
                "browser HTTPS lifecycle: replacement preparation inherits the active trust targets");
            using (var prepared = certificates.OpenPreparedForTest())
            {
                foreach (TrustTarget target in JournalTargets(folder, "Pending")) trust.Plant(target, prepared);
            }

            Run("remove");
            check(trust.Installed.SetEquals(["unrelated"]),
                "browser HTTPS lifecycle: manually imported inherited targets are cleaned up by remove");
            if (OperatingSystem.IsLinux())
            {
                check(Refused(() => certificates.Run("prepare", false, null, null, TextWriter.Null)),
                    "browser HTTPS lifecycle: Linux preparation without a trust destination is refused");
            }
            else
            {
                Console.WriteLine("  SKIP browser HTTPS Linux target-free preparation check: Windows and macOS always record their OS store");
            }

            certificates.Run("prepare", false, null, null, TextWriter.Null, inspectionOnly: true);
            check(!Refused(() => { using var prepared = certificates.OpenPreparedForTest(); }),
                "browser HTTPS lifecycle: an explicit inspection-only preparation needs no trust destination");
            Run("remove");

            // Status keeps expiry, key and trust apart and never claims trust is gone when that is unknown.
            Run("setup");
            using var statusLeaf = certificates.Open();
            certificates.Clock = () => DateTimeOffset.UtcNow.AddYears(11);
            string expiredStatus = Status();
            certificates.Clock = () => DateTimeOffset.UtcNow;
            check(expiredStatus.Contains("(expired)", StringComparison.Ordinal) &&
                expiredStatus.Contains("Private key: available and matches the certificate", StringComparison.Ordinal) &&
                expiredStatus.Contains("because the certificate expired", StringComparison.Ordinal),
                "browser HTTPS lifecycle: an expired certificate does not make a good private key look missing");
            trust.FailRemove = true;
            check(Refused(() => Run("replace")), "browser HTTPS lifecycle: cleanup interrupted for the status checks");
            trust.FailRemove = false;
            check(Status().Contains("(trust remains)", StringComparison.Ordinal),
                "browser HTTPS lifecycle: a retired generation with trust left says so");
            foreach (TrustTarget target in JournalTargets(folder)) trust.UnavailableTargets.Add(target.ToString());
            string unknownStatus = Status();
            check(unknownStatus.Contains("absence of trust is not established", StringComparison.Ordinal) &&
                !unknownStatus.Contains("no trust remains", StringComparison.Ordinal),
                "browser HTTPS lifecycle: unavailable trust checks are not reported as absence");
            trust.UnavailableTargets.Clear();
            foreach (TrustTarget target in JournalRetiredTargets(folder)) trust.Withdraw(target, statusLeaf);
            if (OperatingSystem.IsWindows())
            {
                trust.MachineWideDigest = BrowserCertificate.Digest(statusLeaf);
                check(Status().Contains("trusted machine-wide", StringComparison.Ordinal),
                    "browser HTTPS lifecycle: machine-wide trust is reported");
                trust.MachineWideDigest = null;
            }

            Run("replace");
        }
        finally
        {
            trust.FailInstall = trust.FailRemove = false;
            trust.CrashAfterInstallTarget = null;
            trust.UnavailableTargets.Clear();
            try { Run("remove"); } catch { }
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            Directory.Delete(folder, true);
        }
    }

    private static string CertificatePath(string folder, X509Certificate2 certificate)
    {
        string directory = Path.Combine(folder, "browser-https");
        return Directory.GetFiles(directory, "*.cer").Single(path =>
            X509CertificateLoader.LoadCertificate(File.ReadAllBytes(path)).RawData.SequenceEqual(certificate.RawData));
    }

    private static TrustTarget[] JournalTargets(string folder, string role = "Active")
    {
        var json = JsonNode.Parse(File.ReadAllText(Path.Combine(folder, "browser-https", "state.json")))!.AsObject();
        return [.. json[role]!["Targets"]!.AsArray().Select(item =>
            new TrustTarget((string)item!["Kind"]!, (string)item!["Path"]!))];
    }

    private static TrustTarget[] JournalRetiredTargets(string folder)
    {
        var json = JsonNode.Parse(File.ReadAllText(Path.Combine(folder, "browser-https", "state.json")))!.AsObject();
        return [.. json["Retired"]!.AsArray().SelectMany(generation => generation!["Targets"]!.AsArray()).Select(item =>
            new TrustTarget((string)item!["Kind"]!, (string)item!["Path"]!))];
    }

    private static TrustTarget[] JournalConfirmed(string folder, string role)
    {
        var json = JsonNode.Parse(File.ReadAllText(Path.Combine(folder, "browser-https", "state.json")))!.AsObject();
        return [.. (json[role]!["Confirmed"]?.AsArray() ?? []).Select(item =>
            new TrustTarget((string)item!["Kind"]!, (string)item!["Path"]!))];
    }

    private static void InjectTarget(string folder, TrustTarget target)
    {
        string path = Path.Combine(folder, "browser-https", "state.json");
        var json = JsonNode.Parse(File.ReadAllText(path))!.AsObject();
        json["Active"]!["Targets"]!.AsArray().Add(new JsonObject
        {
            ["Kind"] = target.Kind,
            ["Path"] = target.Path,
        });
        File.WriteAllText(path, json.ToJsonString());
    }

    private static async Task ListenerAsync(string folder, TestTrust trust, X509Certificate2 leaf, X509Certificate2 old, Action<bool, string> check)
    {
        using var machine = new SoftwareSigningKey();
        using var authority = new SoftwareSigningKey();
        var state = StateDatabase.InFolder(folder);
        using var deployment = LocalDeployment.Create(folder, machine, _ => authority, "browser-https-test");
        using var identity = X509CertificateLoader.LoadCertificate(deployment.IdentityCertificate);
        check(Refused(() => BrowserCertificate.Validate(identity, DateTimeOffset.UtcNow)),
            "browser HTTPS: a machine identity certificate is not a browser certificate");
        check(MachineCertificates.ValidateIdentity(leaf.RawData, DateTimeOffset.UtcNow) is not null &&
            MachineCertificates.ValidateLeaf(leaf, identity.RawData, DateTimeOffset.UtcNow) is not null,
            "browser HTTPS: machine mTLS rejects the browser certificate as an identity or a leaf");

        // The ordinary host startup opens the persisted browser certificate and leases its state.
        using var service = HostService.Start(new HostServiceOptions
        {
            State = state,
            Store = new SecretStore(state),
            Deployment = deployment,
            Port = 0,
            BrowserCertificatesFixture = new BrowserCertificates(folder, trust),
        });
        check(service.BrowserListenerAddresses.All(address => new Uri(address).IsLoopback &&
            new Uri(address).Scheme == "https") && service.BrowserListenerAddresses.Count > 0,
            "browser HTTPS: production listener is TLS-only on loopback");
        using var current = X509CertificateLoader.LoadCertificate(leaf.RawData);
        using var previous = X509CertificateLoader.LoadCertificate(old.RawData);
        using var trusted = SelfCheck.BrowserProbe(current, service.Port);
        using var stale = SelfCheck.BrowserProbe(previous, service.Port);
        using var status = await trusted.GetAsync("/api/v1/status");
        check(status.IsSuccessStatusCode, "browser HTTPS: SPA API serves TLS under the exact configured leaf");
        using var foreign = new HttpRequestMessage(HttpMethod.Get, "/api/v1/status");
        foreign.Headers.TryAddWithoutValidation("Origin", "https://localhost");
        using var forbidden = await trusted.SendAsync(foreign);
        check(forbidden.StatusCode == HttpStatusCode.Forbidden, "browser HTTPS: foreign Origin is refused");
        using var plain = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(5) };
        try
        {
            using var reply = await plain.GetAsync($"http://127.0.0.1:{service.Port}/api/v1/status");
            check(!reply.IsSuccessStatusCode, "browser HTTPS: the production port does not serve plaintext");
        }
        catch (HttpRequestException)
        {
            check(true, "browser HTTPS: the production port refused a plaintext connection");
        }

        using var cli = await trusted.GetAsync("/v1/status");
        check(cli.StatusCode == HttpStatusCode.NotFound, "browser HTTPS: CLI routes are not exposed on the browser listener");
        try
        {
            using var refused = await stale.GetAsync("/api/v1/status");
            check(false, "browser HTTPS: the TLS client must reject the replacement when it trusts the old certificate");
        }
        catch (HttpRequestException)
        {
            check(true, "browser HTTPS: old exact trust rejects replacement without changing TLS validation");
        }
    }

    private static void Open(BrowserCertificates certificates)
    {
        using var leaf = certificates.Open();
    }

    private static bool Refused(Action operation)
    {
        try
        {
            operation();
            return false;
        }
        catch (Exception error) when (BrowserCertificates.IsLifecycleError(error))
        {
            return true;
        }
    }

    private static string Message(Action operation)
    {
        try
        {
            operation();
            return "";
        }
        catch (Exception error) when (BrowserCertificates.IsLifecycleError(error))
        {
            return error.Message;
        }
    }

    private sealed class TestTrust : IBrowserTrust
    {
        private readonly Dictionary<string, HashSet<string>> _byTarget = [];

        public HashSet<string> Unrelated { get; } = [];
        public bool FailInstall { get; set; }
        public string? FailInstallTarget { get; set; }
        public bool FailRemove { get; set; }
        public HashSet<string> UnavailableTargets { get; } = [];
        public string? MachineWideDigest { get; set; }
        public string? CrashAfterInstallTarget { get; set; }
        public HashSet<string> GoneTargets { get; } = [];
        public HashSet<string> BrokenFlagTargets { get; } = [];

        public HashSet<string> Installed => [.. _byTarget.Values.SelectMany(entries => entries).Concat(Unrelated)];

        public bool Contains(TrustTarget target, X509Certificate2 certificate, string path)
        {
            if (UnavailableTargets.Contains(target.ToString()))
            {
                throw new IOException("simulated unavailable trust target " + target);
            }

            return !BrokenFlagTargets.Contains(target.ToString()) && Present(target, certificate, path);
        }

        public bool Present(TrustTarget target, X509Certificate2 certificate, string path)
        {
            if (UnavailableTargets.Contains(target.ToString()))
            {
                throw new IOException("simulated unavailable trust target " + target);
            }

            return _byTarget.TryGetValue(target.ToString(), out var entries) &&
                entries.Contains(BrowserCertificate.Digest(certificate));
        }

        public void Install(TrustTarget target, X509Certificate2 certificate, string path, bool permitPrompt, TextWriter output)
        {
            if (FailInstall || FailInstallTarget == target.ToString())
            {
                throw new IOException("simulated interrupted trust installation in " + target);
            }

            Entry(target).Add(BrowserCertificate.Digest(certificate));
            if (CrashAfterInstallTarget == target.ToString())
            {
                throw new IOException("simulated process exit after the OS trusted the certificate in " + target);
            }
        }

        public void Plant(TrustTarget target, X509Certificate2 certificate) =>
            Entry(target).Add(BrowserCertificate.Digest(certificate));

        public void MakeAvailable(TrustTarget target) => UnavailableTargets.Remove(target.ToString());

        public bool ProfileGone(TrustTarget target) => GoneTargets.Contains(target.ToString());

        public void Remove(TrustTarget target, X509Certificate2 certificate, string path, bool permitPrompt, TextWriter output)
        {
            if (FailRemove) throw new IOException("simulated interrupted trust cleanup");
            Entry(target).Remove(BrowserCertificate.Digest(certificate));
        }

        public void Withdraw(TrustTarget target, X509Certificate2 certificate) =>
            Entry(target).Remove(BrowserCertificate.Digest(certificate));

        public bool IsMachineWideTrusted(X509Certificate2 certificate) =>
            MachineWideDigest == BrowserCertificate.Digest(certificate);

        private HashSet<string> Entry(TrustTarget target)
        {
            if (!_byTarget.TryGetValue(target.ToString(), out var entries))
            {
                entries = [];
                _byTarget[target.ToString()] = entries;
            }

            return entries;
        }
    }
}
