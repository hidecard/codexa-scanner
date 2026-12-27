import { useState, useEffect, useRef } from 'react';
import {
  StartPortScan,
  StopPortScan,
  StartCIDRSweep,
  AnalyzeBulkURLs,
  ExportJSON,
  ExportPortsCSV,
  ExportText,
  ExportPDF,
  EnumerateSubdomains,
  FuzzPaths,
  InspectTLS,
  IPInformation,
  DNSIntelligence,
  SearchScanHistory,
  DiffLatestPortScans,
  DiffHistoryEntries,
  DiffLatestWebAuditScans,
  DeleteScanHistoryEntry,
  ClearScanHistory,
  GetRemediationKnowledge,
  PauseScans,
  ResumeScans,
  IsScansPaused,
  CreateWorkspace,
  ListWorkspaces,
  DeleteWorkspace,
  GetWorkspaceScans,
  UpdateHistoryWorkspace,
  GetFindingTags,
  GetFindingNotes,
  SetFindingTag,
  SetFindingNote,
  DeleteFindingTag,
  DeleteFindingNote,
  ImportNmapXML,
  ImportNmapXMLFile,
  ImportNmapXMLToWorkspace,
  ImportSubdomains,
  ImportSubdomainsFile,
  ImportSubdomainsToWorkspace,
  InspectHTTP,
  ReplayHTTPRequest,
  SyncLatestCVEs,
  GetLatestThreatFeed,
  SyncLiveCVEFeed,
  GetCachedCVEFeed,
  GetHistoryDBPath,
  IsHistoryDBReady,
  CheckForUpdates,
} from '../wailsjs/go/main/App';
import { EventsOn, EventsOff, BrowserOpenURL } from '../wailsjs/runtime/runtime';
import { main } from '../wailsjs/go/models';
import { AssetTreeNode, assetTreeToSVG, buildAssetTree, filterAssetTree } from './assetTree';
import { ActiveTab, GuideLang, NAV_GROUPS, GROUP_ORDER } from './lib/nav';
import { errorMessage, loadRuleFile, parseCustomHeaders } from './lib/helpers';
import { CIDRSweepResult } from './lib/cidr';
import { DashboardTab } from './components/tabs/DashboardTab';
import { ScannerTab } from './components/tabs/ScannerTab';
import { AnalyzerTab } from './components/tabs/AnalyzerTab';
import { SubdomainsTab } from './components/tabs/SubdomainsTab';
import { FuzzerTab } from './components/tabs/FuzzerTab';
import { TlsTab } from './components/tabs/TlsTab';
import { DnsTab } from './components/tabs/DnsTab';
import { IpTab } from './components/tabs/IpTab';
import { AssetTreeTab } from './components/tabs/AssetTreeTab';
import { HistoryTab } from './components/tabs/HistoryTab';
import { PlaybookTab } from './components/tabs/PlaybookTab';
import { CommandPalette } from './components/tabs/CommandPalette';
import { FindingDrawer } from './components/tabs/FindingDrawer';
import { WorkspacesTab } from './components/tabs/WorkspacesTab';
import { SchedulesTab } from './components/tabs/SchedulesTab';
import { ImportTab } from './components/tabs/ImportTab';
import { InspectorTab } from './components/tabs/InspectorTab';
import { AboutTab } from './components/tabs/AboutTab';
import { CveFeedTab } from './components/tabs/CveFeedTab';
import { Icon, Spinner } from './components/ui';
import { ShortcutsDialog } from './components/ShortcutsDialog';
import { GO_SEQUENCE_TIMEOUT_MS, resolveShortcut } from './lib/shortcuts';

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('dashboard');
  const [updateInfo, setUpdateInfo] = useState<any>(null);
  const [updateDismissed, setUpdateDismissed] = useState(false);
  useEffect(() => { CheckForUpdates(false).then((i:any)=>{ if(i?.updateAvailable) setUpdateInfo(i); }).catch(()=>{}); }, []);


  // --- Port Scanner States ---
  const [target, setTarget] = useState('scanme.nmap.org');
  const [startPort, setStartPort] = useState(1);
  const [endPort, setEndPort] = useState(1024);
  const [scopeConfirmed, setScopeConfirmed] = useState(false);
  const [workers, setWorkers] = useState(200);
  const [timeoutMs, setTimeoutMs] = useState(800);
  const [isScanning, setIsScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [findings, setFindings] = useState<main.PortFinding[]>([]);
  const [scanError, setScanError] = useState('');
  const [resolvedScanTarget, setResolvedScanTarget] = useState('');
  const [httpError, setHttpError] = useState('');

  // --- CIDR Sweep States ---
  const [cidrTarget, setCidrTarget] = useState('192.168.1.0/24');
  const [cidrStartPort, setCidrStartPort] = useState(1);
  const [cidrEndPort, setCidrEndPort] = useState(1024);
  const [cidrScopeConfirmed, setCidrScopeConfirmed] = useState(false);
  const [cidrWorkers, setCidrWorkers] = useState(10);
  const [cidrTimeoutMs, setCidrTimeoutMs] = useState(800);
  const [cidrRps, setCidrRps] = useState(0);
  const [cidrJitterMs, setCidrJitterMs] = useState(0);
  const [isCIDRScanning, setIsCIDRScanning] = useState(false);
  const [cidrProgress, setCidrProgress] = useState(0);
  const [cidrResults, setCidrResults] = useState<CIDRSweepResult | null>(null);
  const [cidrError, setCidrError] = useState('');

  // --- Bulk HTTP Analyzer States ---
  const [bulkUrls, setBulkUrls] = useState('https://example.com\nhttps://google.com\nhttps://github.com');
  const [scopeFileText, setScopeFileText] = useState('');
  const [scopeFileName, setScopeFileName] = useState('');
  const [excludeFileText, setExcludeFileText] = useState('');
  const [excludeFileName, setExcludeFileName] = useState('');
  const [httpThreads, setHttpThreads] = useState(10);
  const [httpDelayMs, setHttpDelayMs] = useState(0);
  const [allowPrivateHTTPTargets, setAllowPrivateHTTPTargets] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [httpResults, setHttpResults] = useState<main.BulkHeaderResult[]>([]);
  const [copiedVerificationCommand, setCopiedVerificationCommand] = useState('');

  // --- Authorized recon modules ---
  const [subdomain, setSubdomain] = useState('example.com');
  const [subdomainWordlist, setSubdomainWordlist] = useState('www\napi\nmail\ndev\nstaging');
  const [useDNSBrute, setUseDNSBrute] = useState(false);
  const [subdomainResult, setSubdomainResult] = useState<main.SubdomainResult | null>(null);
  const [fuzzBaseURL, setFuzzBaseURL] = useState('https://example.com');
  const [fuzzWordlist, setFuzzWordlist] = useState('/admin\n/dashboard\n/robots.txt\n/.well-known/security.txt');
  const [fuzzConcurrency, setFuzzConcurrency] = useState(5);
  const [fuzzDelayMs, setFuzzDelayMs] = useState(0);
  const [fuzzResult, setFuzzResult] = useState<main.PathFuzzResult | null>(null);
  const [tlsTarget, setTlsTarget] = useState('example.com:443');
  const [tlsResult, setTlsResult] = useState<main.TLSInspection | null>(null);
  const [dnsDomain, setDnsDomain] = useState('example.com');
  const [includeRDAP, setIncludeRDAP] = useState(false);
  const [dnsResult, setDnsResult] = useState<main.DNSIntelligenceResult | null>(null);
  const [ipTarget, setIpTarget] = useState('8.8.8.8');
  const [ipResult, setIpResult] = useState<main.IPInformationResult | null>(null);
  const [historyTarget, setHistoryTarget] = useState('scanme.nmap.org');
  const [historyEntries, setHistoryEntries] = useState<main.HistoryEntry[]>([]);
  const [assetTreeQuery, setAssetTreeQuery] = useState('');
  const [assetTreeExpanded, setAssetTreeExpanded] = useState<Set<string>>(new Set());
  const [assetTreeSelected, setAssetTreeSelected] = useState<AssetTreeNode | null>(null);
  const [selectedHistoryIds, setSelectedHistoryIds] = useState<number[]>([]);
  const [historySearch, setHistorySearch] = useState('');
  const [historyTypeFilter, setHistoryTypeFilter] = useState<'all' | 'port' | 'http' | 'subdomain' | 'fuzzer' | 'tls' | 'dns' | 'ip'>('all');
  const [portDiff, setPortDiff] = useState<main.PortScanDiff | null>(null);
  const [webAuditDiff, setWebAuditDiff] = useState<main.WebAuditDiff | null>(null);
  const [snapshotDiff, setSnapshotDiff] = useState<main.SnapshotDiff | null>(null);
  const [isReconBusy, setIsReconBusy] = useState(false);
  const [reconError, setReconError] = useState('');
  const [isHistoryBusy, setIsHistoryBusy] = useState(false);
  const [historyError, setHistoryError] = useState('');

  // Phase 17
  const [httpRps, setHttpRps] = useState(0);
  const [httpJitterMs, setHttpJitterMs] = useState(0);
  const [fuzzRps, setFuzzRps] = useState(0);
  const [fuzzJitterMs, setFuzzJitterMs] = useState(0);
  const [requestUserAgent, setRequestUserAgent] = useState('');
  const [requestTimeout, setRequestTimeout] = useState(10);
  const [customHeaders, setCustomHeaders] = useState('Authorization: Bearer ***\nCookie: session=***');
  const [customHeadersOpen, setCustomHeadersOpen] = useState(false);
  const [proxyURL, setProxyURL] = useState('');
  const [isPaused, setIsPaused] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const pendingGoAtRef = useRef(0);
  const [paletteQuery, setPaletteQuery] = useState('');
  const [remediationKB, setRemediationKB] = useState<any | null>(null);
  const [playbookLang, setPlaybookLang] = useState<GuideLang>('en');
  const [playbookStack, setPlaybookStack] = useState('Next.js');
  const [playbookQuery, setPlaybookQuery] = useState('');
  const [findingDrawerId, setFindingDrawerId] = useState<string | null>(null);
  const [findingDrawerHistoryId, setFindingDrawerHistoryId] = useState<number | null>(null);
  const selectedHistoryEntries = historyEntries.filter((entry) => selectedHistoryIds.includes(entry.id));
  const assetTreeNodes = filterAssetTree(buildAssetTree(historyEntries), assetTreeQuery);
  const [detectedTechStack, setDetectedTechStack] = useState('Next.js');

  // Phase 15 - Import & HTTP Inspector
  const [importNmapFile, setImportNmapFile] = useState<File | null>(null);
  const [importNmapText, setImportNmapText] = useState('');
  const [importSubdomainsFile, setImportSubdomainsFile] = useState<File | null>(null);
  const [importSubdomainsText, setImportSubdomainsText] = useState('');
  const [importWorkspaceID, setImportWorkspaceID] = useState<number | null>(null);
  const [nmapImportResult, setNmapImportResult] = useState<main.NmapImportResult | null>(null);
  const [subdomainImportResult, setSubdomainImportResult] = useState<main.SubdomainImportResult | null>(null);
  const [importError, setImportError] = useState('');

  const [inspectURL, setInspectURL] = useState('');
  const [inspectMethod, setInspectMethod] = useState<'GET' | 'HEAD' | 'OPTIONS'>('GET');
  const [inspectHeaders, setInspectHeaders] = useState('');
  const [inspectAllowPrivate, setInspectAllowPrivate] = useState(false);
  const [inspectTimeout, setInspectTimeout] = useState(10);
  const [inspectResult, setInspectResult] = useState<main.HTTPInspectorResponse | null>(null);
  const [inspectError, setInspectError] = useState('');
  const [isInspecting, setIsInspecting] = useState(false);

  // Phase 16 - Workspaces & Analyst Triage
  const [workspaces, setWorkspaces] = useState<main.Workspace[]>([]);
  const [selectedWorkspaceID, setSelectedWorkspaceID] = useState<number | null>(null);
  const [newWorkspaceName, setNewWorkspaceName] = useState('');
  const [newWorkspaceDesc, setNewWorkspaceDesc] = useState('');
  const [workspaceError, setWorkspaceError] = useState('');
  const [findingTags, setFindingTags] = useState<main.FindingTag[]>([]);
  const [findingNotes, setFindingNotes] = useState<main.FindingNote[]>([]);
  const [newTag, setNewTag] = useState<'verified' | 'false_positive' | 'needs_review' | 'accepted_risk'>('verified');
  const [newNote, setNewNote] = useState('');
  const [tagNoteHistoryID, setTagNoteHistoryID] = useState<number | null>(null);
  const [tagNoteFindingID, setTagNoteFindingID] = useState<string>('');
  const [threatFeed, setThreatFeed] = useState<main.ThreatFeedItem[]>([]);
  const [threatFeedDays, setThreatFeedDays] = useState(7);
  const [isThreatFeedBusy, setIsThreatFeedBusy] = useState(false);
  const [threatFeedStatus, setThreatFeedStatus] = useState('');
  const [threatFeedError, setThreatFeedError] = useState('');
  const [isHistoryDBReady, setIsHistoryDBReady] = useState(false);

  // CVE Feed Tab State
  const [cveFeedSummary, setCVEFeedSummary] = useState<main.CVEFeedSummary | null>(null);
  const [cveFeedFilter, setCVEFeedFilter] = useState<'ALL' | 'KEV' | 'CRITICAL' | 'AFFECTED'>('ALL');
  const [cveFeedSearch, setCVEFeedSearch] = useState('');
  const [isCVEFeedLoading, setIsCVEFeedLoading] = useState(false);
  const [cveFeedError, setCVEFeedError] = useState('');
  const [cveFeedLastSynced, setCVEFeedLastSynced] = useState('');
  const [cveFeedStatus, setCVEFeedStatus] = useState('');

  useEffect(() => {
    EventsOn('port:found', (finding: main.PortFinding) => {
      setFindings((prev) => [...prev, finding].sort((a, b) => a.port - b.port));
    });

    EventsOn('scan:progress', (pct: number) => {
      setProgress(pct);
    });

    EventsOn('scan:done', (status: string) => {
      setIsScanning(false);
      setIsPaused(false);
      if (status === 'completed') {
        setProgress(100);
      } else if (status === 'cancelled') {
        setProgress((current) => Math.min(current, 99));
        setScanError('Scan cancelled.');
      } else if (status === 'failed') {
        setScanError((current) => current || 'Scan failed unexpectedly. Check the application log for details.');
      }
    });
    EventsOn('scan:target', (address: string) => setResolvedScanTarget(address));
    EventsOn('scan:error', (message: string) => setScanError(message));
    EventsOn('scan:control', (state: string) => setIsPaused(state === 'paused'));

    // CIDR Sweep events
    EventsOn('cidr:progress', (pct: number) => setCidrProgress(pct));
    EventsOn('cidr:sweep-done', (result: CIDRSweepResult) => {
      setIsCIDRScanning(false);
      setIsPaused(false);
      setCidrResults(result);
      setCidrProgress(100);
    });
    EventsOn('scan:status', (status: string) => {
      if (status === 'running' && isCIDRScanning) {
        // already running
      }
    });

    return () => {
      EventsOff('port:found');
      EventsOff('scan:progress');
      EventsOff('scan:done');
      EventsOff('scan:target');
      EventsOff('scan:error');
      EventsOff('scan:control');
      EventsOff('cidr:progress');
      EventsOff('cidr:sweep-done');
    };
  }, []);

  useEffect(() => {
    void (async () => { try { setRemediationKB(await GetRemediationKnowledge()); } catch {} })();
  }, []);
  const refreshThreatFeed = async (days = threatFeedDays) => {
    try { 
      const feed = await GetLatestThreatFeed(days); 
      setThreatFeed(feed); 
      setThreatFeedError('');
      setIsHistoryDBReady(true);
    } catch (error) { 
      const msg = errorMessage(error, 'Unable to load local CVE cache.');
      setThreatFeedError(msg);
      setIsHistoryDBReady(!msg.includes('SQLite cache is not available'));
    }
  };
  const syncThreatFeed = async () => {
    if (!isHistoryDBReady) {
      setThreatFeedError('Local SQLite database is not ready. Please wait for initialization or check application logs.');
      return;
    }
    setIsThreatFeedBusy(true); setThreatFeedStatus('Syncing CISA KEV and NVD…'); setThreatFeedError('');
    try { 
      const result = await SyncLatestCVEs(); 
      await refreshThreatFeed(threatFeedDays); 
      if (result.usedCacheOnly) {
        const warningMsg = result.warnings?.length ? ` · ${result.warnings.join('; ')}` : '';
        setThreatFeedStatus(`Using existing local cache (remote sync unavailable)${warningMsg}`);
      } else {
        setThreatFeedStatus(`${result.stored} CVEs cached locally${result.warnings?.length ? ` · ${result.warnings.length} source warning(s)` : ''}`);
      }
    }
    catch (error) { await refreshThreatFeed(threatFeedDays); setThreatFeedStatus('Using existing local cache (remote sync unavailable).'); setThreatFeedError(errorMessage(error, 'Feed sync failed; bundled advisory data and local cache remain active.')); }
    finally { setIsThreatFeedBusy(false); }
  };
  useEffect(() => { void refreshThreatFeed(7); }, []);

  const loadCVEFeed = async () => {
    setIsCVEFeedLoading(true);
    setCVEFeedError('');
    try {
      const summary = await GetCachedCVEFeed(cveFeedFilter, cveFeedFilter === 'AFFECTED');
      setCVEFeedSummary(summary);
      if (summary.lastSyncedAt) {
        const d = new Date(summary.lastSyncedAt);
        setCVEFeedLastSynced(d.toLocaleString());
      }
      setCVEFeedStatus(`Loaded ${summary.totalCached} CVEs from local cache (${summary.kevCount} KEV, ${summary.affectedCount} affecting your assets)`);
    } catch (error) {
      setCVEFeedError(errorMessage(error, 'Failed to load CVE feed'));
    } finally {
      setIsCVEFeedLoading(false);
    }
  };

  const syncCVEFeed = async () => {
    setIsCVEFeedLoading(true);
    setCVEFeedStatus('Syncing CISA KEV and NVD…');
    setCVEFeedError('');
    try {
      const summary = await SyncLiveCVEFeed('');
      setCVEFeedSummary(summary);
      if (summary.lastSyncedAt) {
        const d = new Date(summary.lastSyncedAt);
        setCVEFeedLastSynced(d.toLocaleString());
      }
      if (summary.syncError) {
        setCVEFeedStatus(`Sync completed with warnings: ${summary.syncError}`);
      } else {
        setCVEFeedStatus(`Synced ${summary.totalCached} CVEs (${summary.kevCount} KEV, ${summary.affectedCount} affecting your assets)`);
      }
    } catch (error) {
      setCVEFeedError(errorMessage(error, 'Sync failed'));
    } finally {
      setIsCVEFeedLoading(false);
    }
  };

  useEffect(() => {
    void (async () => {
      try {
        const ws = await ListWorkspaces();
        setWorkspaces(ws || []);
      } catch {}
    })();
  }, []);

  const togglePause = async () => {
    try { if (isPaused) { await ResumeScans(); setIsPaused(false); } else { await PauseScans(); setIsPaused(true); } } catch {}
  };
  const detectStackFromResult = (res?: main.BulkHeaderResult | null) => {
    const techs = ((res?.technologies || []).concat(res?.edgeServices || [])).map(t => (t || '').toLowerCase()).join(' ');
    if (techs.includes('next')) return 'Next.js';
    if (techs.includes('laravel') || techs.includes('php')) return 'Laravel';
    if (techs.includes('express') || techs.includes('node')) return 'Express';
    if (techs.includes('nginx')) return 'Nginx';
    if (techs.includes('apache')) return 'Apache';
    if (techs.includes('supabase')) return 'Supabase';
    return 'Next.js';
  };
  const openFindingGuide = (id: string, res?: main.BulkHeaderResult | null, historyId?: number) => {
    const stack = detectStackFromResult(res);
    setDetectedTechStack(stack); setPlaybookStack(stack); setFindingDrawerId(id);
    if (historyId !== undefined) setFindingDrawerHistoryId(historyId);
  };
  const lookupGuide = (id: string | null) => {
    if (!id || !remediationKB?.entries) return null;
    const entries = remediationKB.entries as any[];
    let e = entries.find((x: any) => x.id === id);
    if (!e) {
      const prefixes = ['client-secret-pattern-', 'cookie-secure-missing', 'cookie-httponly-missing', 'cookie-samesite-missing', 'db-error-'];
      const p = prefixes.find(px => id.startsWith(px));
      if (p) e = entries.find((x: any) => x.id === p);
    }
    if (!e) e = entries.find((x: any) => x.id === 'generic-finding');
    return e || null;
  };
  const guideText = (obj: any, key: string) => (obj?.[key]?.[playbookLang] || obj?.[key]?.en || '');
  const guideList = (obj: any, key: string): string[] => (obj?.[key]?.[playbookLang] || obj?.[key]?.en || []);

  const handleStartScan = async () => {
    const confirmedScope = scopeConfirmed;
    setScopeConfirmed(false);
    setScanError('');
    setResolvedScanTarget('');
    setFindings([]);
    setProgress(0);
    setIsScanning(true);

    try {
      const status = await StartPortScan(
        target,
        Number(startPort),
        Number(endPort),
        Number(workers),
        Number(timeoutMs),
        confirmedScope
      );

      if (status !== 'STARTED') {
        setScanError(status);
        setIsScanning(false);
      }
    } catch (error) {
      setScanError(errorMessage(error, 'Unable to start the port scan. Try again.'));
      setIsScanning(false);
    }
  };

  const handleStopScan = async () => {
    try {
      await StopPortScan();
    } catch (error) {
      setScanError(errorMessage(error, 'Unable to stop the port scan. Try again.'));
    }
  };

  const handleStartCIDRSweep = async () => {
    const confirmedScope = cidrScopeConfirmed;
    setCidrScopeConfirmed(false);
    setCidrError('');
    setCidrResults(null);
    setCidrProgress(0);
    setIsCIDRScanning(true);

    try {
      const status = await StartCIDRSweep(
        cidrTarget,
        Number(cidrStartPort),
        Number(cidrEndPort),
        Number(cidrWorkers),
        Number(cidrTimeoutMs),
        confirmedScope,
        Number(cidrRps),
        Number(cidrJitterMs)
      );

      if (status !== 'STARTED') {
        setCidrError(status);
        setIsCIDRScanning(false);
      }
    } catch (error) {
      setCidrError(errorMessage(error, 'Unable to start the CIDR sweep. Try again.'));
      setIsCIDRScanning(false);
    }
  };

  const handleStopCIDRSweep = async () => {
    try {
      await StopPortScan();
    } catch (error) {
      setCidrError(errorMessage(error, 'Unable to stop the CIDR sweep. Try again.'));
    }
  };

  const handleBulkAnalyze = async () => {
    const allowPrivateForBatch = allowPrivateHTTPTargets;
    setAllowPrivateHTTPTargets(false);
    setIsAnalyzing(true);
    setHttpResults([]);
    setHttpError('');
    try {
      const headers = parseCustomHeaders(customHeaders);
      const res = await AnalyzeBulkURLs(bulkUrls, Number(httpThreads), allowPrivateForBatch, Number(httpDelayMs), Number(httpRps), Number(httpJitterMs), requestUserAgent, Number(requestTimeout), headers, proxyURL, scopeFileText, excludeFileText, main.CustomRulesFile.createFrom({ secretPatterns: [], headerRules: [], pathWordlists: [] }));
      setHttpResults(res || []);
    } catch (error) {
      setHttpError(errorMessage(error, 'Unable to analyze the URLs. Check the inputs and try again.'));
    } finally {
      setIsAnalyzing(false);
    }
  };

  const runSubdomainDiscovery = async () => {
    setIsReconBusy(true);
    setReconError('');
    try {
      setSubdomainResult(await EnumerateSubdomains(subdomain, subdomainWordlist.split(/\r?\n/), useDNSBrute));
    } catch (error) {
      setReconError(errorMessage(error, 'Unable to enumerate subdomains. Try again.'));
    } finally {
      setIsReconBusy(false);
    }
  };
  const runPathFuzzer = async () => {
    setIsReconBusy(true);
    setReconError('');
    try {
      setFuzzResult(await FuzzPaths(fuzzBaseURL, fuzzWordlist.split(/\r?\n/), Number(fuzzConcurrency), Number(fuzzDelayMs), Number(fuzzRps), Number(fuzzJitterMs), requestUserAgent, Number(requestTimeout), proxyURL));
    } catch (error) {
      setReconError(errorMessage(error, 'Unable to run path checks. Try again.'));
    } finally {
      setIsReconBusy(false);
    }
  };
  const runTLSInspector = async () => {
    setIsReconBusy(true);
    setReconError('');
    try {
      setTlsResult(await InspectTLS(tlsTarget));
    } catch (error) {
      setReconError(errorMessage(error, 'Unable to inspect TLS. Check the target and try again.'));
    } finally {
      setIsReconBusy(false);
    }
  };
  const runDNSIntelligence = async () => {
    setIsReconBusy(true);
    setReconError('');
    try {
      setDnsResult(await DNSIntelligence(dnsDomain, includeRDAP));
    } catch (error) {
      setReconError(errorMessage(error, 'Unable to inspect DNS records. Check the domain and try again.'));
    } finally {
      setIsReconBusy(false);
    }
  };
  const runIPInformation = async () => {
    setIsReconBusy(true);
    setReconError('');
    try {
      setIpResult(await IPInformation(ipTarget));
    } catch (error) {
      setReconError(errorMessage(error, 'Unable to inspect the IP address. Check the input and try again.'));
    } finally {
      setIsReconBusy(false);
    }
  };
  const refreshHistory = async () => {
    setIsHistoryBusy(true);
    setHistoryError('');
    try {
      const entries = await SearchScanHistory(50, historyTypeFilter === 'all' ? '' : historyTypeFilter, historySearch.trim());
      const nextEntries = entries || [];
      setHistoryEntries(nextEntries);
      setSelectedHistoryIds((previous) => previous.filter((id) => nextEntries.some((entry) => entry.id === id)));
      const target = historyTarget.trim();
      setPortDiff(target ? await DiffLatestPortScans(target) : null);
      setWebAuditDiff(target ? await DiffLatestWebAuditScans(target) : null);
    } catch (error) {
      setHistoryError(errorMessage(error, 'Unable to load local scan history. Try again.'));
      setHistoryEntries([]);
      setPortDiff(null);
      setWebAuditDiff(null);
    } finally {
      setIsHistoryBusy(false);
    }
  };

  const runWebAuditDiff = async () => {
    setIsHistoryBusy(true);
    setHistoryError('');
    try {
      const target = historyTarget.trim();
      setWebAuditDiff(target ? await DiffLatestWebAuditScans(target) : null);
    } catch (error) {
      setHistoryError(errorMessage(error, 'Unable to compare Web Audit snapshots. Try again.'));
      setWebAuditDiff(null);
    } finally {
      setIsHistoryBusy(false);
    }
  };

  const runSnapshotCompare = async () => {
    if (selectedHistoryIds.length !== 2) return;
    setIsHistoryBusy(true);
    setHistoryError('');
    try {
      setSnapshotDiff(await DiffHistoryEntries(selectedHistoryIds[0], selectedHistoryIds[1]));
    } catch (error) {
      setSnapshotDiff(null);
      setHistoryError(errorMessage(error, 'Unable to compare the selected snapshots. Select two entries of the same scan type, target, and workspace.'));
    } finally {
      setIsHistoryBusy(false);
    }
  };

  const handleDeleteHistoryEntry = async (id: number) => {
    if (!window.confirm('Delete this history entry? This cannot be undone.')) return;
    setIsHistoryBusy(true);
    setHistoryError('');
    try {
      await DeleteScanHistoryEntry(id);
      await refreshHistory();
    } catch (error) {
      setHistoryError(errorMessage(error, 'Unable to delete the history entry. Try again.'));
      setIsHistoryBusy(false);
    }
  };

  const handleClearHistory = async () => {
    if (!window.confirm('Clear all local scan history? This cannot be undone.')) return;
    setIsHistoryBusy(true);
    setHistoryError('');
    try {
      await ClearScanHistory();
      setHistoryEntries([]);
      setSelectedHistoryIds([]);
      setPortDiff(null);
      setWebAuditDiff(null);
    } catch (error) {
      setHistoryError(errorMessage(error, 'Unable to clear local scan history. Try again.'));
    } finally {
      setIsHistoryBusy(false);
    }
  };

  const toggleHistorySelection = (id: number) => {
    setSelectedHistoryIds((previous) => previous.includes(id) ? previous.filter((value) => value !== id) : [...previous, id]);
  };

  const exportEngagementReport = (format: 'json' | 'pdf') => {
    if (!selectedHistoryEntries.length) return;
    const filename = format === 'json' ? 'engagement_report.json' : 'engagement_report.pdf';
    const payload = JSON.stringify(selectedHistoryEntries);
    if (format === 'json') void ExportJSON(filename, payload);
    else void ExportPDF(filename, payload);
  };
  const toggleAssetTreeNode = (id: string) => {
    setAssetTreeExpanded((previous) => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };
  const selectAssetTreeNode = (node: AssetTreeNode) => {
    setAssetTreeSelected(node);
    if (node.findingId) {
      setFindingDrawerId(node.findingId);
      setFindingDrawerHistoryId(node.historyId ?? null);
    }
  };
  const expandAllAssetTree = () => {
    const ids = new Set<string>();
    const visit = (nodes: AssetTreeNode[]) => nodes.forEach((node) => { ids.add(node.id); visit(node.children); });
    visit(assetTreeNodes);
    setAssetTreeExpanded(ids);
  };
  const downloadAssetTreeFile = (filename: string, content: string | Blob, type: string) => {
    const blob = content instanceof Blob ? content : new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    anchor.click();
    URL.revokeObjectURL(url);
  };
  const exportAssetTreeSVG = () => downloadAssetTreeFile('codexa-asset-tree.svg', assetTreeToSVG(assetTreeNodes), 'image/svg+xml');
  const exportAssetTreeJSON = () => downloadAssetTreeFile('codexa-asset-tree.json', JSON.stringify(assetTreeNodes, null, 2), 'application/json');
  const exportAssetTreePNG = async () => {
    const svgBlob = new Blob([assetTreeToSVG(assetTreeNodes)], { type: 'image/svg+xml' });
    const url = URL.createObjectURL(svgBlob);
    const image = new Image();
    image.onload = () => {
      const canvas = document.createElement('canvas');
      canvas.width = 1400;
      canvas.height = Math.max(120, assetTreeNodes.length * 120 + 64);
      const context = canvas.getContext('2d');
      if (context) {
        context.fillStyle = '#020617';
        context.fillRect(0, 0, canvas.width, canvas.height);
        context.drawImage(image, 0, 0, canvas.width, canvas.height);
        canvas.toBlob((blob) => { if (blob) downloadAssetTreeFile('codexa-asset-tree.png', blob, 'image/png'); }, 'image/png');
      }
      URL.revokeObjectURL(url);
    };
    image.src = url;
  };

  useEffect(() => {
    if (findingDrawerHistoryId === null) { setFindingTags([]); setFindingNotes([]); return; }
    let cancelled = false;
    void (async () => {
      try {
        const [tags, notes] = await Promise.all([GetFindingTags(findingDrawerHistoryId), GetFindingNotes(findingDrawerHistoryId)]);
        if (!cancelled) { setFindingTags(tags || []); setFindingNotes(notes || []); }
      } catch { if (!cancelled) { setFindingTags([]); setFindingNotes([]); } }
    })();
    return () => { cancelled = true; };
  }, [findingDrawerHistoryId]);
  useEffect(() => {
    void refreshHistory();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const addSubdomainsToHTTP = () => {
    if (!subdomainResult) return;
    setBulkUrls(subdomainResult.names.slice(0, 100).map((name) => `https://${name}`).join('\n'));
    setActiveTab('analyzer');
  };

  // Phase 15 - Import handlers
  const handleImportNmap = async (useWorkspace: boolean) => {
    setImportError('');
    const file = importNmapFile;
    const text = importNmapText;
    if (!file && !text.trim()) {
      setImportError('Select a file or paste Nmap XML content');
      return;
    }
    try {
      let result: main.NmapImportResult;
      if (file) {
        result = useWorkspace && importWorkspaceID ? await ImportNmapXMLToWorkspace(await file.text(), importWorkspaceID) : await ImportNmapXMLFile(file.name);
      } else {
        result = useWorkspace && importWorkspaceID ? await ImportNmapXMLToWorkspace(text, importWorkspaceID) : await ImportNmapXML(text);
      }
      setNmapImportResult(result);
      if (result.errors?.length) setImportError(result.errors.join('; '));
      await refreshHistory();
    } catch (error) {
      setImportError(errorMessage(error, 'Import failed'));
    }
  };

  const handleImportSubdomains = async (useWorkspace: boolean) => {
    setImportError('');
    const file = importSubdomainsFile;
    const text = importSubdomainsText;
    if (!file && !text.trim()) {
      setImportError('Select a file or paste subdomain list');
      return;
    }
    try {
      let result: main.SubdomainImportResult;
      if (file) {
        result = useWorkspace && importWorkspaceID ? await ImportSubdomainsToWorkspace(await file.text(), importWorkspaceID) : await ImportSubdomainsFile(file.name);
      } else {
        result = useWorkspace && importWorkspaceID ? await ImportSubdomainsToWorkspace(text, importWorkspaceID) : await ImportSubdomains(text);
      }
      setSubdomainImportResult(result);
      if (result.errors?.length) setImportError(result.errors.join('; '));
      await refreshHistory();
    } catch (error) {
      setImportError(errorMessage(error, 'Import failed'));
    }
  };

  // Phase 15 - HTTP Inspector handlers
  const handleInspect = async () => {
    if (!inspectURL.trim()) {
      setInspectError('URL is required');
      return;
    }
    setInspectError('');
    setIsInspecting(true);
    try {
      const headers = parseCustomHeaders(inspectHeaders);
      const req: main.HTTPInspectorRequest = {
        url: inspectURL.trim(),
        method: inspectMethod,
        headers,
        allowPrivate: inspectAllowPrivate,
        timeoutSeconds: inspectTimeout,
      };
      const result = await InspectHTTP(req);
      setInspectResult(result);
      if (result.error) setInspectError(result.error);
    } catch (error) {
      setInspectError(errorMessage(error, 'Inspection failed'));
    } finally {
      setIsInspecting(false);
    }
  };

  const handleReplay = async (modifications: Partial<main.HTTPInspectorRequest>) => {
    if (!inspectResult?.request) return;
    setInspectError('');
    setIsInspecting(true);
    try {
      const originalReq: main.HTTPInspectorRequest = {
        url: inspectResult.request.url,
        method: inspectResult.request.method,
        headers: inspectResult.request.headers,
        allowPrivate: inspectAllowPrivate,
        timeoutSeconds: inspectTimeout,
      };
      const result = await ReplayHTTPRequest(originalReq, modifications as main.HTTPInspectorRequest);
      setInspectResult(result);
      if (result.error) setInspectError(result.error);
    } catch (error) {
      setInspectError(errorMessage(error, 'Replay failed'));
    } finally {
      setIsInspecting(false);
    }
  };

  // Phase 16 - Workspace handlers
  const loadWorkspaces = async () => {
    try {
      const ws = await ListWorkspaces();
      setWorkspaces(ws || []);
    } catch (error) {
      setWorkspaceError(errorMessage(error, 'Failed to load workspaces'));
    }
  };

  const handleCreateWorkspace = async () => {
    if (!newWorkspaceName.trim()) {
      setWorkspaceError('Workspace name is required');
      return;
    }
    setWorkspaceError('');
    try {
      const id = await CreateWorkspace(newWorkspaceName.trim(), newWorkspaceDesc.trim());
      setNewWorkspaceName('');
      setNewWorkspaceDesc('');
      await loadWorkspaces();
      setSelectedWorkspaceID(id);
    } catch (error) {
      setWorkspaceError(errorMessage(error, 'Failed to create workspace'));
    }
  };

  const handleDeleteWorkspace = async (id: number) => {
    if (!window.confirm('Delete this workspace? This will unassign all associated scan history entries.')) return;
    setWorkspaceError('');
    try {
      await DeleteWorkspace(id);
      await loadWorkspaces();
      if (selectedWorkspaceID === id) setSelectedWorkspaceID(null);
    } catch (error) {
      setWorkspaceError(errorMessage(error, 'Failed to delete workspace'));
    }
  };

  const handleAssignHistoryToWorkspace = async (historyID: number) => {
    if (selectedWorkspaceID === null) return;
    try {
      await UpdateHistoryWorkspace(historyID, selectedWorkspaceID);
      await refreshHistory();
    } catch (error) {
      setWorkspaceError(errorMessage(error, 'Failed to assign to workspace'));
    }
  };

  const handleSetFindingTag = async (findingID: string, tag: string) => {
    const historyID = findingDrawerHistoryId ?? tagNoteHistoryID;
    if (historyID === null) return;
    try {
      await SetFindingTag(historyID, findingID, tag);
      const tags = await GetFindingTags(historyID);
      setFindingTags(tags);
    } catch (error) {
      setWorkspaceError(errorMessage(error, 'Failed to set tag'));
    }
  };

  const handleDeleteFindingTag = async (findingID: string) => {
    if (tagNoteHistoryID === null) return;
    try {
      await DeleteFindingTag(tagNoteHistoryID, findingID);
      const tags = await GetFindingTags(tagNoteHistoryID);
      setFindingTags(tags);
    } catch (error) {
      setWorkspaceError(errorMessage(error, 'Failed to delete tag'));
    }
  };

  const handleSetFindingNote = async (findingID: string, note: string) => {
    const historyID = findingDrawerHistoryId ?? tagNoteHistoryID;
    if (historyID === null) return;
    try {
      await SetFindingNote(historyID, findingID, note);
      const notes = await GetFindingNotes(historyID);
      setFindingNotes(notes);
    } catch (error) {
      setWorkspaceError(errorMessage(error, 'Failed to set note'));
    }
  };

  const handleDeleteFindingNote = async (findingID: string) => {
    if (tagNoteHistoryID === null) return;
    try {
      await DeleteFindingNote(tagNoteHistoryID, findingID);
      const notes = await GetFindingNotes(tagNoteHistoryID);
      setFindingNotes(notes);
    } catch (error) {
      setWorkspaceError(errorMessage(error, 'Failed to delete note'));
    }
  };

  const getGradeColor = (grade: string) => {
    if (grade.startsWith('A')) return 'bg-emerald-950 text-emerald-400 border-emerald-700';
    if (grade === 'B') return 'bg-sky-950 text-sky-400 border-sky-700';
    if (grade === 'C') return 'bg-amber-950 text-amber-400 border-amber-700';
    return 'bg-rose-950 text-rose-400 border-rose-700';
  };

  const getSeverityColor = (severity: string) => {
    if (severity === 'critical' || severity === 'high') return 'border-rose-800 bg-rose-950/50 text-rose-300';
    if (severity === 'medium') return 'border-amber-800 bg-amber-950/40 text-amber-300';
    if (severity === 'low') return 'border-sky-800 bg-sky-950/40 text-sky-300';
    return 'border-slate-700 bg-slate-800/50 text-slate-300';
  };

  const getTLSProbeLabel = (status: string) => {
    if (status === 'supported') return 'Supported';
    if (status === 'not_supported') return 'Not supported';
    return 'Inconclusive';
  };

  const getTLSProbeColor = (status: string) => {
    if (status === 'supported') return 'border-rose-700 bg-rose-950/40 text-rose-300';
    if (status === 'not_supported') return 'border-emerald-800 bg-emerald-950/40 text-emerald-300';
    return 'border-amber-800 bg-amber-950/40 text-amber-300';
  };

  const formatHistoryResult = (raw: string) => {
    try { return JSON.stringify(JSON.parse(raw), null, 2); }
    catch { return raw; }
  };

  const escapeHtml = (value: unknown) => String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

  const buildWebAuditSummary = (results: main.BulkHeaderResult[]) => {
    const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<string, number>;
    let riskTotal = 0;
    let graded = 0;
    let errors = 0;
    for (const r of results) {
      if (r.error) { errors += 1; continue; }
      if (typeof r.riskScore === 'number') { riskTotal += r.riskScore; graded += 1; }
      for (const f of r.findings || []) {
        const s = String(f.severity || 'info').toLowerCase();
        sev[s] = (sev[s] || 0) + 1;
      }
    }
    const avgRisk = graded ? Math.round(riskTotal / graded) : 0;
    return { sev, avgRisk, errors, targets: results.length, findings: Object.values(sev).reduce((a, b) => a + b, 0) };
  };

  const buildWebAuditHTML = (results: main.BulkHeaderResult[]) => {
    const summary = buildWebAuditSummary(results);
    const rows = results.map((r) => `
      <section class="card">
        <h2>${escapeHtml(r.url || '(unknown target)')}</h2>
        ${r.error ? `<p class="error"><strong>Error:</strong> ${escapeHtml(r.error)}</p>` : `
        <p><strong>Status:</strong> ${escapeHtml(r.statusCode)} &nbsp; <strong>Grade:</strong> ${escapeHtml(r.grade)} &nbsp; <strong>Risk:</strong> ${escapeHtml(r.riskScore)}/100</p>
        ${r.finalUrl && r.finalUrl !== r.url ? `<p><strong>Final URL:</strong> ${escapeHtml(r.finalUrl)}</p>` : ''}
        ${r.title ? `<p><strong>Title:</strong> ${escapeHtml(r.title)}</p>` : ''}
        ${(r.findings || []).length ? `<h3>Findings &amp; remediation</h3><ul>${(r.findings || []).map((f) => `<li><strong>[${escapeHtml(f.severity)}]</strong> ${escapeHtml(f.title)}${f.evidence ? `<br/><em>Evidence:</em> ${escapeHtml(f.evidence)}` : ''}${f.description ? `<br/>${escapeHtml(f.description)}` : ''}${f.recommendation ? `<br/><em>Remediation:</em> ${escapeHtml(f.recommendation)}` : ''}</li>`).join('')}</ul>` : '<p>No passive findings reported.</p>'}
        ${(r.missing || []).length ? `<p><strong>Missing headers:</strong> ${r.missing.map(escapeHtml).join(', ')}</p>` : ''}
        `}
      </section>`).join('');
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Codexa Scanner - Web Audit Report</title>
<style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#020617;color:#e2e8f0;margin:24px;line-height:1.5}h1{color:#34d399;margin:0 0 4px} .muted{color:#94a3b8} .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:16px 0} .stat{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:12px} .card{background:#0f172a;border:1px solid #1e293b;border-radius:12px;padding:14px;margin:12px 0} .error{color:#fca5a5} ul{margin:8px 0 0 18px} li{margin:6px 0} a{color:#34d399}</style></head><body>
<h1>Web Audit Summary Report</h1>
<p class="muted">Generated ${escapeHtml(new Date().toISOString())} · Codexa Scanner · Developed by <a href="https://arkaryan.net/">H!D3-C4rD</a></p>
<div class="grid">
  <div class="stat"><div class="muted">Targets</div><div><strong>${summary.targets}</strong></div></div>
  <div class="stat"><div class="muted">Errors</div><div><strong>${summary.errors}</strong></div></div>
  <div class="stat"><div class="muted">Avg Risk</div><div><strong>${summary.avgRisk}/100</strong></div></div>
  <div class="stat"><div class="muted">Findings</div><div><strong>${summary.findings}</strong></div></div>
  <div class="stat"><div class="muted">Critical/High</div><div><strong>${summary.sev.critical + summary.sev.high}</strong></div></div>
  <div class="stat"><div class="muted">Med/Low/Info</div><div><strong>${summary.sev.medium}/${summary.sev.low}/${summary.sev.info}</strong></div></div>
</div>
${rows || '<p>No results.</p>'}
<p class="muted">Bounded passive analysis of observed responses; findings are heuristics, not proof of exploitability. Review and redact sensitive data before sharing.</p>
</body></html>`;
  };

  const buildWebAuditMarkdown = (results: main.BulkHeaderResult[]) => {
    const summary = buildWebAuditSummary(results);
    const lines: string[] = [];
    lines.push('# Web Audit Summary Report');
    lines.push('');
    lines.push(`- Generated: ${new Date().toISOString()}`);
    lines.push('- Tool: Codexa Scanner');
    lines.push('- Developed by: [H!D3-C4rD](https://arkaryan.net/)');
    lines.push('');
    lines.push('## Summary');
    lines.push(`- Targets: ${summary.targets} (errors: ${summary.errors})`);
    lines.push(`- Average risk: ${summary.avgRisk}/100`);
    lines.push(`- Findings: ${summary.findings} (critical ${summary.sev.critical}, high ${summary.sev.high}, medium ${summary.sev.medium}, low ${summary.sev.low}, info ${summary.sev.info})`);
    lines.push('');
    for (const r of results) {
      lines.push(`## ${r.url || '(unknown target)'}`);
      if (r.error) {
        lines.push(`- Error: ${r.error}`);
        lines.push('');
        continue;
      }
      lines.push(`- Status: ${r.statusCode} | Grade: ${r.grade} | Risk: ${r.riskScore}/100`);
      if (r.finalUrl && r.finalUrl !== r.url) lines.push(`- Final URL: ${r.finalUrl}`);
      if (r.title) lines.push(`- Title: ${r.title}`);
      if ((r.missing || []).length) lines.push(`- Missing headers: ${r.missing.join(', ')}`);
      if ((r.findings || []).length) {
        lines.push('- Findings & remediation:');
        for (const f of r.findings || []) {
          lines.push(`  - **[${f.severity}] ${f.title}**${f.evidence ? ` (evidence: ${f.evidence})` : ''}`);
          if (f.description) lines.push(`    - ${f.description}`);
          if (f.recommendation) lines.push(`    - Remediation: ${f.recommendation}`);
        }
      } else {
        lines.push('- No passive findings reported.');
      }
      lines.push('');
    }
    lines.push('> Bounded passive analysis of observed responses; findings are heuristics, not proof of exploitability. Review and redact sensitive data before sharing.');
    return lines.join('\n');
  };

  const busy = isScanning || isAnalyzing || isReconBusy || isHistoryBusy;
  const activeGroup = GROUP_ORDER.find((g) => NAV_GROUPS[g].tabs.some((t) => t.id === activeTab));
  const activeLabel = activeGroup ? NAV_GROUPS[activeGroup].tabs.find((t) => t.id === activeTab)?.label : '';
  const goTab = (tab: ActiveTab) => {
    setActiveTab(tab);
    if (tab === 'history' || tab === 'assetTree') void refreshHistory();
    if (tab === 'workspaces' || tab === 'schedules') void loadWorkspaces();
  };

  // Keyboard shortcuts: ? help dialog, Ctrl/Cmd+K palette, Esc close,
  // Alt+1..9 and g-then-letter module navigation (see lib/shortcuts.ts).
  // Plain-key shortcuts never fire while typing in a field.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const pendingGo = Date.now() - pendingGoAtRef.current < GO_SEQUENCE_TIMEOUT_MS;
      const action = resolveShortcut(e, { helpOpen: shortcutsOpen, paletteOpen: commandPaletteOpen, pendingGo });
      if (pendingGo) pendingGoAtRef.current = 0;
      if (!action) return;
      if (action.type !== 'close') e.preventDefault();
      if (action.type === 'toggle-palette') { setCommandPaletteOpen((v) => !v); setPaletteQuery(''); setShortcutsOpen(false); }
      else if (action.type === 'toggle-help') { setShortcutsOpen((v) => !v); setCommandPaletteOpen(false); }
      else if (action.type === 'close') { setShortcutsOpen(false); setCommandPaletteOpen(false); setFindingDrawerId(null); }
      else if (action.type === 'arm-go') { pendingGoAtRef.current = Date.now(); }
      else if (action.type === 'nav') { setShortcutsOpen(false); goTab(action.tab); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

  return (
    <div className="app-shell min-h-screen w-full max-w-full overflow-x-clip font-sans lg:grid lg:grid-cols-[264px_minmax(0,1fr)]">
      {/* Sidebar (desktop) / top bar + scrollable nav (phone) */}
      <header className="cx-sidebar border-b border-slate-800 lg:sticky lg:top-0 lg:flex lg:h-screen lg:flex-col lg:border-b-0 lg:border-r">
        <div className="flex items-center gap-3 px-4 pt-4 pb-3 sm:px-5 lg:px-5 lg:pt-6">
          <img src="/logo.svg" alt="" className="h-11 w-11 shrink-0 rounded-2xl ring-1 ring-emerald-500/40 shadow-lg shadow-emerald-950/50" />
          <div className="min-w-0 flex-1">
            <h1 className="text-[15px] font-extrabold tracking-[0.14em] text-emerald-400">CODEXA SCANNER</h1>
            <p className="text-[10.5px] leading-snug text-slate-400">Authorized Network &amp; Web Security Assessment</p>
          </div>
          <span className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold lg:hidden ${busy ? 'border-amber-700/60 bg-amber-950/60 text-amber-300' : 'border-emerald-800/60 bg-emerald-950/60 text-emerald-300'}`} title={busy ? 'Busy' : 'Ready'}>
            {busy ? <Spinner size={11} /> : <span className="h-2 w-2 rounded-full bg-emerald-400" />}
            {busy ? 'Working' : 'Ready'}
          </span>
        </div>
        <nav aria-label="Scanner modules" className="flex gap-1 overflow-x-auto px-3 pb-3 lg:min-h-0 lg:flex-1 lg:flex-col lg:gap-0 lg:overflow-y-auto lg:px-3 lg:pb-4">
          {GROUP_ORDER.map((group) => (
            <div key={group} className="flex shrink-0 items-center gap-1 lg:mb-1 lg:flex-col lg:items-stretch lg:gap-0.5">
              <div className="hidden px-3 pt-3 pb-1 text-[10px] font-bold uppercase tracking-[0.14em] text-slate-500 lg:block">{NAV_GROUPS[group].label}</div>
              {NAV_GROUPS[group].tabs.map((tab) => (
                <button key={tab.id} type="button" onClick={() => goTab(tab.id)} aria-pressed={activeTab === tab.id}
                  className={`cx-nav-item flex shrink-0 items-center gap-2.5 whitespace-nowrap rounded-xl px-3 py-[7px] text-left text-[13px] font-medium ${activeTab === tab.id ? 'text-emerald-200' : 'text-slate-400 hover:bg-slate-800/70 hover:text-white'}`}>
                  <Icon name={tab.id} size={16} className={activeTab === tab.id ? 'text-emerald-300' : 'text-slate-500'} />
                  {tab.label}
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="hidden px-4 pb-5 lg:block">
          <button type="button" onClick={() => setCommandPaletteOpen(true)} title="Command palette (Ctrl/Cmd+K)"
            className="flex w-full items-center gap-2.5 rounded-xl border border-slate-700/70 bg-slate-900/70 px-3 py-2.5 text-left text-[13px] text-slate-400 hover:border-emerald-700/60 hover:text-slate-200">
            <Icon name="command" size={15} /> Command palette
            <span className="ml-auto flex gap-1"><span className="cx-kbd">Ctrl</span><span className="cx-kbd">K</span></span>
          </button>
          <button type="button" onClick={() => setShortcutsOpen(true)} title="Keyboard shortcuts (?)"
            className="mt-2 flex w-full items-center gap-2.5 rounded-xl border border-slate-700/70 bg-slate-900/70 px-3 py-2.5 text-left text-[13px] text-slate-400 hover:border-emerald-700/60 hover:text-slate-200">
            <Icon name="command" size={15} /> Keyboard shortcuts
            <span className="ml-auto flex gap-1"><span className="cx-kbd">?</span></span>
          </button>
          <p className="mt-4 text-center text-[11px] text-slate-500">Developed by{' '}
            <button type="button" onClick={() => BrowserOpenURL('https://arkaryan.net/')} className="min-h-0 text-emerald-400 underline underline-offset-2 hover:text-emerald-300">H!D3-C4rD</button>
          </p>
        </div>
      </header>
      <div className="min-w-0 px-3 py-4 sm:px-5 sm:py-6 lg:px-8">
        <div className="mx-auto mb-5 flex w-full max-w-screen-2xl items-center gap-3">
          <div className="min-w-0 flex-1">
            <div className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-500">{activeGroup ? NAV_GROUPS[activeGroup].label : ''}</div>
            <div className="truncate text-xl font-bold tracking-tight text-slate-50" aria-hidden="true">{activeLabel}</div>
          </div>
          <span className={`hidden shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold sm:inline-flex ${busy ? 'border-amber-700/60 bg-amber-950/60 text-amber-300' : 'border-emerald-800/60 bg-emerald-950/60 text-emerald-300'}`}>
            {busy ? <Spinner size={11} /> : <span className="h-2 w-2 rounded-full bg-emerald-400" />}{busy ? 'Working' : 'Ready'}
          </span>
          <button type="button" onClick={() => setCommandPaletteOpen(true)} aria-label="Open command palette"
            className="flex shrink-0 items-center gap-2 rounded-xl border border-slate-700/70 bg-slate-900/70 px-3 py-2 text-xs font-semibold text-slate-300 hover:border-emerald-700/60 lg:hidden">
            <Icon name="command" size={14} /> <span className="cx-kbd">Ctrl K</span>
          </button>
          <button type="button" onClick={() => setShortcutsOpen(true)} aria-label="Open keyboard shortcuts"
            className="flex shrink-0 items-center gap-2 rounded-xl border border-slate-700/70 bg-slate-900/70 px-3 py-2 text-xs font-semibold text-slate-300 hover:border-emerald-700/60 lg:hidden">
            <span className="cx-kbd">?</span>
          </button>
        </div>
      <main key={activeTab} className="cx-fade-in mx-auto w-full min-w-0 max-w-screen-2xl">
      {updateInfo && !updateDismissed && (
        <div role="status" className="mb-4 flex flex-wrap items-center gap-2.5 rounded-xl border border-emerald-800/70 bg-emerald-950/50 px-3.5 py-3 text-[13px] text-emerald-100">
          <span>Update available / အသစ်ထွက်ပြီ: <strong>v{updateInfo.latest}</strong> (current v{updateInfo.current})</span>
          <button type="button" onClick={() => BrowserOpenURL(updateInfo.url)} className="rounded-lg bg-emerald-600 px-3 py-1 font-semibold text-white hover:bg-emerald-500">Download / ဒေါင်းလုဒ်</button>
          <button type="button" aria-label="Dismiss update" onClick={() => setUpdateDismissed(true)} className="ml-auto text-emerald-300 hover:text-white">✕</button>
        </div>
      )}
      {reconError && (
        <div role="alert" className="mb-4 flex items-start gap-2.5 rounded-xl border border-rose-800/70 bg-rose-950/50 px-3.5 py-3 text-[13px] text-rose-200">
          <Icon name="alert" size={16} className="mt-0.5 text-rose-300" /><span>{reconError}</span>
        </div>
      )}

      <DashboardTab findings={findings} activeTab={activeTab} errorMessage={errorMessage} historyEntries={historyEntries} historyTarget={historyTarget} httpResults={httpResults} isHistoryBusy={isHistoryBusy} portDiff={portDiff} setHistoryError={setHistoryError} setHistoryTarget={setHistoryTarget} setIsHistoryBusy={setIsHistoryBusy} setPortDiff={setPortDiff} setWebAuditDiff={setWebAuditDiff} target={target} />
      <ScannerTab activeTab={activeTab} cidrEndPort={cidrEndPort} cidrError={cidrError} cidrJitterMs={cidrJitterMs} cidrProgress={cidrProgress} cidrResults={cidrResults} cidrRps={cidrRps} cidrScopeConfirmed={cidrScopeConfirmed} cidrStartPort={cidrStartPort} cidrTarget={cidrTarget} cidrTimeoutMs={cidrTimeoutMs} cidrWorkers={cidrWorkers} endPort={endPort} findings={findings} handleStartCIDRSweep={handleStartCIDRSweep} handleStartScan={handleStartScan} handleStopCIDRSweep={handleStopCIDRSweep} handleStopScan={handleStopScan} isCIDRScanning={isCIDRScanning} isScanning={isScanning} progress={progress} resolvedScanTarget={resolvedScanTarget} scanError={scanError} scopeConfirmed={scopeConfirmed} setCidrEndPort={setCidrEndPort} setCidrJitterMs={setCidrJitterMs} setCidrRps={setCidrRps} setCidrScopeConfirmed={setCidrScopeConfirmed} setCidrStartPort={setCidrStartPort} setCidrTarget={setCidrTarget} setCidrTimeoutMs={setCidrTimeoutMs} setCidrWorkers={setCidrWorkers} setEndPort={setEndPort} setScopeConfirmed={setScopeConfirmed} setStartPort={setStartPort} setTarget={setTarget} setTimeoutMs={setTimeoutMs} setWorkers={setWorkers} startPort={startPort} target={target} timeoutMs={timeoutMs} workers={workers} />
      <AnalyzerTab activeTab={activeTab} allowPrivateHTTPTargets={allowPrivateHTTPTargets} buildWebAuditHTML={buildWebAuditHTML} buildWebAuditMarkdown={buildWebAuditMarkdown} bulkUrls={bulkUrls} copiedVerificationCommand={copiedVerificationCommand} customHeaders={customHeaders} excludeFileName={excludeFileName} getGradeColor={getGradeColor} getSeverityColor={getSeverityColor} handleBulkAnalyze={handleBulkAnalyze} httpDelayMs={httpDelayMs} httpError={httpError} httpJitterMs={httpJitterMs} httpResults={httpResults} httpRps={httpRps} httpThreads={httpThreads} isAnalyzing={isAnalyzing} isPaused={isPaused} loadRuleFile={loadRuleFile} openFindingGuide={openFindingGuide} proxyURL={proxyURL} requestTimeout={requestTimeout} requestUserAgent={requestUserAgent} scopeFileName={scopeFileName} setAllowPrivateHTTPTargets={setAllowPrivateHTTPTargets} setBulkUrls={setBulkUrls} setCopiedVerificationCommand={setCopiedVerificationCommand} setCustomHeaders={setCustomHeaders} setExcludeFileName={setExcludeFileName} setExcludeFileText={setExcludeFileText} setHttpDelayMs={setHttpDelayMs} setHttpJitterMs={setHttpJitterMs} setHttpRps={setHttpRps} setHttpThreads={setHttpThreads} setProxyURL={setProxyURL} setRequestTimeout={setRequestTimeout} setRequestUserAgent={setRequestUserAgent} setScopeFileName={setScopeFileName} setScopeFileText={setScopeFileText} togglePause={togglePause} />
      <SubdomainsTab activeTab={activeTab} addSubdomainsToHTTP={addSubdomainsToHTTP} isReconBusy={isReconBusy} runSubdomainDiscovery={runSubdomainDiscovery} setSubdomain={setSubdomain} setSubdomainWordlist={setSubdomainWordlist} setUseDNSBrute={setUseDNSBrute} subdomain={subdomain} subdomainResult={subdomainResult} subdomainWordlist={subdomainWordlist} useDNSBrute={useDNSBrute} />
      <FuzzerTab activeTab={activeTab} fuzzBaseURL={fuzzBaseURL} fuzzConcurrency={fuzzConcurrency} fuzzDelayMs={fuzzDelayMs} fuzzJitterMs={fuzzJitterMs} fuzzResult={fuzzResult} fuzzRps={fuzzRps} fuzzWordlist={fuzzWordlist} isPaused={isPaused} isReconBusy={isReconBusy} proxyURL={proxyURL} runPathFuzzer={runPathFuzzer} setFuzzBaseURL={setFuzzBaseURL} setFuzzConcurrency={setFuzzConcurrency} setFuzzDelayMs={setFuzzDelayMs} setFuzzJitterMs={setFuzzJitterMs} setFuzzRps={setFuzzRps} setFuzzWordlist={setFuzzWordlist} setProxyURL={setProxyURL} togglePause={togglePause} />
      <TlsTab activeTab={activeTab} getTLSProbeColor={getTLSProbeColor} getTLSProbeLabel={getTLSProbeLabel} isReconBusy={isReconBusy} runTLSInspector={runTLSInspector} setTlsTarget={setTlsTarget} tlsResult={tlsResult} tlsTarget={tlsTarget} />
      <DnsTab activeTab={activeTab} dnsDomain={dnsDomain} dnsResult={dnsResult} includeRDAP={includeRDAP} isReconBusy={isReconBusy} runDNSIntelligence={runDNSIntelligence} setDnsDomain={setDnsDomain} setIncludeRDAP={setIncludeRDAP} />
      <IpTab activeTab={activeTab} ipResult={ipResult} ipTarget={ipTarget} isReconBusy={isReconBusy} runIPInformation={runIPInformation} setIpTarget={setIpTarget} />
      <AssetTreeTab activeTab={activeTab} assetTreeExpanded={assetTreeExpanded} assetTreeNodes={assetTreeNodes} assetTreeQuery={assetTreeQuery} assetTreeSelected={assetTreeSelected} expandAllAssetTree={expandAllAssetTree} exportAssetTreeJSON={exportAssetTreeJSON} exportAssetTreePNG={exportAssetTreePNG} exportAssetTreeSVG={exportAssetTreeSVG} historyEntries={historyEntries} selectAssetTreeNode={selectAssetTreeNode} setAssetTreeExpanded={setAssetTreeExpanded} setAssetTreeQuery={setAssetTreeQuery} setFindingDrawerHistoryId={setFindingDrawerHistoryId} setFindingDrawerId={setFindingDrawerId} toggleAssetTreeNode={toggleAssetTreeNode} />
      <HistoryTab activeTab={activeTab} exportEngagementReport={exportEngagementReport} formatHistoryResult={formatHistoryResult} handleClearHistory={handleClearHistory} handleDeleteHistoryEntry={handleDeleteHistoryEntry} historyEntries={historyEntries} historyError={historyError} historySearch={historySearch} historyTarget={historyTarget} historyTypeFilter={historyTypeFilter} isHistoryBusy={isHistoryBusy} portDiff={portDiff} refreshHistory={refreshHistory} runSnapshotCompare={runSnapshotCompare} runWebAuditDiff={runWebAuditDiff} selectedHistoryEntries={selectedHistoryEntries} selectedHistoryIds={selectedHistoryIds} setHistorySearch={setHistorySearch} setHistoryTarget={setHistoryTarget} setHistoryTypeFilter={setHistoryTypeFilter} snapshotDiff={snapshotDiff} toggleHistorySelection={toggleHistorySelection} webAuditDiff={webAuditDiff} />
      <PlaybookTab activeTab={activeTab} detectedTechStack={detectedTechStack} guideText={guideText} playbookLang={playbookLang} playbookQuery={playbookQuery} remediationKB={remediationKB} setFindingDrawerId={setFindingDrawerId} setPlaybookLang={setPlaybookLang} setPlaybookQuery={setPlaybookQuery} setPlaybookStack={setPlaybookStack} />
      <ShortcutsDialog open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
      <CommandPalette commandPaletteOpen={commandPaletteOpen} isPaused={isPaused} loadCVEFeed={loadCVEFeed} loadWorkspaces={loadWorkspaces} paletteQuery={paletteQuery} refreshHistory={refreshHistory} setActiveTab={setActiveTab} setCommandPaletteOpen={setCommandPaletteOpen} setPaletteQuery={setPaletteQuery} syncCVEFeed={syncCVEFeed} togglePause={togglePause} />
      <FindingDrawer detectedTechStack={detectedTechStack} findingDrawerHistoryId={findingDrawerHistoryId} findingDrawerId={findingDrawerId} findingNotes={findingNotes} findingTags={findingTags} guideList={guideList} guideText={guideText} handleSetFindingNote={handleSetFindingNote} handleSetFindingTag={handleSetFindingTag} lookupGuide={lookupGuide} newNote={newNote} newTag={newTag} playbookLang={playbookLang} playbookStack={playbookStack} remediationKB={remediationKB} setFindingDrawerId={setFindingDrawerId} setNewNote={setNewNote} setNewTag={setNewTag} setPlaybookLang={setPlaybookLang} setPlaybookStack={setPlaybookStack} />
      <WorkspacesTab activeTab={activeTab} formatHistoryResult={formatHistoryResult} handleAssignHistoryToWorkspace={handleAssignHistoryToWorkspace} handleCreateWorkspace={handleCreateWorkspace} handleDeleteWorkspace={handleDeleteWorkspace} historyEntries={historyEntries} newWorkspaceDesc={newWorkspaceDesc} newWorkspaceName={newWorkspaceName} selectedHistoryIds={selectedHistoryIds} selectedWorkspaceID={selectedWorkspaceID} setHistoryEntries={setHistoryEntries} setNewWorkspaceDesc={setNewWorkspaceDesc} setNewWorkspaceName={setNewWorkspaceName} setSelectedWorkspaceID={setSelectedWorkspaceID} toggleHistorySelection={toggleHistorySelection} workspaceError={workspaceError} workspaces={workspaces} />
      <SchedulesTab activeTab={activeTab} workspaces={workspaces} />
      <ImportTab activeTab={activeTab} handleImportNmap={handleImportNmap} handleImportSubdomains={handleImportSubdomains} importError={importError} importNmapText={importNmapText} importSubdomainsText={importSubdomainsText} nmapImportResult={nmapImportResult} selectedWorkspaceID={selectedWorkspaceID} setImportNmapFile={setImportNmapFile} setImportNmapText={setImportNmapText} setImportSubdomainsFile={setImportSubdomainsFile} setImportSubdomainsText={setImportSubdomainsText} subdomainImportResult={subdomainImportResult} />
      <InspectorTab activeTab={activeTab} handleInspect={handleInspect} handleReplay={handleReplay} inspectAllowPrivate={inspectAllowPrivate} inspectError={inspectError} inspectHeaders={inspectHeaders} inspectMethod={inspectMethod} inspectResult={inspectResult} inspectTimeout={inspectTimeout} inspectURL={inspectURL} isInspecting={isInspecting} parseCustomHeaders={parseCustomHeaders} setInspectAllowPrivate={setInspectAllowPrivate} setInspectError={setInspectError} setInspectHeaders={setInspectHeaders} setInspectMethod={setInspectMethod} setInspectResult={setInspectResult} setInspectTimeout={setInspectTimeout} setInspectURL={setInspectURL} />
      <AboutTab activeTab={activeTab} />
      <CveFeedTab activeTab={activeTab} cveFeedError={cveFeedError} cveFeedFilter={cveFeedFilter} cveFeedLastSynced={cveFeedLastSynced} cveFeedSearch={cveFeedSearch} cveFeedStatus={cveFeedStatus} cveFeedSummary={cveFeedSummary} isCVEFeedLoading={isCVEFeedLoading} loadCVEFeed={loadCVEFeed} setCVEFeedFilter={setCVEFeedFilter} setCVEFeedSearch={setCVEFeedSearch} syncCVEFeed={syncCVEFeed} />

      </main>
      <footer className="mx-auto mt-8 w-full max-w-screen-2xl border-t border-slate-800 pt-3 text-center text-[11px] tracking-wide text-slate-500 lg:hidden">
        Developed by{' '}
        <button type="button" aria-label="Developer site" onClick={() => BrowserOpenURL('https://arkaryan.net/')} className="text-emerald-400 hover:text-emerald-300 underline underline-offset-2">
          H!D3-C4rD
        </button>
      </footer>
      </div>
    </div>
  );
}
