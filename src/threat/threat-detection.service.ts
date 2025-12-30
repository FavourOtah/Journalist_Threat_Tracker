import { Injectable, Logger } from '@nestjs/common';
import axios from 'axios';
import { ThreatService } from './threat.service';

/** === Threat types used when creating records === */
export enum ThreatType {
    SUSPICIOUS_IP_LOGIN = 'SUSPICIOUS_IP_LOGIN',
    PHISHING_LINK = 'PHISHING_LINK',
    FAKE_2FA_PROMPT = 'FAKE_2FA_PROMPT',
    ACCOUNT_TAKEOVER_ATTEMPT = 'ACCOUNT_TAKEOVER_ATTEMPT',
    DOXING_OR_HARASSMENT = 'DOXING_OR_HARASSMENT',
    SPYWARE_DETECTED = 'SPYWARE_DETECTED',
    CLONED_ACCOUNT = 'CLONED_ACCOUNT',
    DDOS_ACTIVITY = 'DDOS_ACTIVITY',
}

interface VirusTotalResponse {
    data: {
        attributes: {
            last_analysis_stats: {
                malicious: number;
                suspicious: number;
                harmless: number;
                undetected: number;
            };
        };
    };
}

@Injectable()
export class ThreatDetectionService {
    private readonly logger = new Logger(ThreatDetectionService.name);

    constructor(private readonly threatService: ThreatService) { }

    /* ======================================================
       CENTRAL ANALYZERS (kept same names/signatures)
    ====================================================== */

    // Login & Auth checks
    async analyzeLoginEvent(userId: string, ip: string, userAgent: string, failedAttempts: number) {
        await this.detectSuspiciousLogin(ip, userId);

        if (failedAttempts >= 5 || this.isUnusualUserAgent(userAgent)) {
            await this.detectAccountTakeover(
                userId,
                'Multiple failed logins or unusual device'
            );
        }
    }

    // File upload checks
    async analyzeFileUpload(userId: string, fileHash: string) {
        await this.detectSpywareFromFile(fileHash, userId);
    }

    // Messaging checks
    async analyzeMessageEvent(userId: string, message: string) {
        // URL scanning (Google Safe Browsing)
        if (message.includes('http')) {
            const urls = this.extractUrls(message);
            for (const url of urls) {
                await this.checkUrlForPhishing(url, userId);
            }
        }
        // Doxing / harassment heuristic
        await this.detectDoxingAttempt(message, userId);
    }

    // DDoS & network monitoring
    async analyzeNetworkEvent(ip: string, requestsPerMinute: number) {
        if (requestsPerMinute > 1000) {
            await this.threatService.createThreat(
                {
                    type: ThreatType.DDOS_ACTIVITY,
                    severity: 'critical',
                    ipAddress: ip,
                    encryptedInfo: 'High traffic volume detected',
                },
                undefined
            );
            this.logger.warn(`DDoS activity detected from IP ${ip}`);
        }
    }

    /* ======================================================
       INDIVIDUAL DETECTION METHODS
    ====================================================== */

    async detectSuspiciousLogin(ip: string, userId?: string) {
        const isBlacklisted = await this.isBlacklistedIP(ip);
        const isFromSuspiciousCountry = await this.isFromSuspiciousRegion(ip);
        const isUsingTorOrVPN = await this.isAnonymousIP(ip);

        if (isBlacklisted || isFromSuspiciousCountry || isUsingTorOrVPN) {
            await this.threatService.createThreat(
                {
                    type: ThreatType.SUSPICIOUS_IP_LOGIN,
                    severity: 'medium',
                    ipAddress: ip,
                    encryptedInfo: 'Auto-detected by system',
                },
                userId
            );
            this.logger.warn(`Suspicious login detected from IP ${ip}`);
        }
    }

    private async isBlacklistedIP(ip: string): Promise<boolean> {
        // Skip in dev or when disabled
        if (!this.shouldRun('CHECK_ABUSEIPDB')) {
            this.logger.warn('AbuseIPDB check skipped (disabled or non-production)');
            return false;
        }
        const key = this.getFirstEnv(['ABUSEIPDB_API_KEY', 'ABUSE_IPDB_KEY']);
        if (!key) {
            this.logger.warn('AbuseIPDB API key missing — skipping');
            return false;
        }
        try {
            const { data } = await axios.get<{ data: { abuseConfidenceScore: number } }>(
                'https://api.abuseipdb.com/api/v2/check',
                {
                    params: { ipAddress: ip, maxAgeInDays: 90 },
                    headers: { Key: key, Accept: 'application/json' },
                }
            );
            return (data?.data?.abuseConfidenceScore ?? 0) >= 70;
        } catch (error: any) {
            if (error?.response?.status === 401) {
                this.logger.error('AbuseIPDB check failed: Invalid API key (401)');
            } else {
                this.logger.error(`AbuseIPDB check failed: ${error?.message || error}`);
            }
            return false;
        }
    }

    private async isFromSuspiciousRegion(ip: string): Promise<boolean> {
        if (!this.shouldRun('CHECK_GEOIP')) {
            this.logger.warn('GeoIP check skipped (disabled or non-production)');
            return false;
        }
        try {
            const { data } = await axios.get<{ country_code: string; country_name?: string }>(
                `https://ipapi.co/${ip}/json/`
            );
            const suspiciousCountries = ['RU', 'KP', 'CN'];
            const flagged = data?.country_code ? suspiciousCountries.includes(data.country_code) : false;
            if (flagged) this.logger.warn(`Login from suspicious country: ${data.country_name || data.country_code}`);
            return flagged;
        } catch (error: any) {
            this.logger.error(`GeoIP check failed: ${error?.message || error}`);
            return false;
        }
    }

    private async isAnonymousIP(ip: string): Promise<boolean> {
        if (!this.shouldRun('CHECK_IPQS')) {
            this.logger.warn('IPQualityScore check skipped (disabled or non-production)');
            return false;
        }
        const key = process.env.IPQS_API_KEY;
        if (!key) {
            this.logger.warn('IPQualityScore API key missing — skipping');
            return false;
        }
        try {
            const { data } = await axios.get<{ proxy: boolean; vpn: boolean; tor: boolean }>(
                `https://ipqualityscore.com/api/json/ip/${key}/${ip}`
            );
            const { proxy, vpn, tor } = data || ({} as any);
            if (proxy || vpn || tor) this.logger.warn(`IP ${ip} appears anonymous (proxy/vpn/tor)`);
            return Boolean(proxy || vpn || tor);
        } catch (error: any) {
            if (error?.response?.status === 401) {
                this.logger.error('IPQualityScore check failed: Invalid API key (401)');
            } else {
                this.logger.error(`IPQualityScore check failed: ${error?.message || error}`);
            }
            return false;
        }
    }

    async checkUrlForPhishing(url: string, userId: string) {
        const flagged = await this.checkGoogleSafeBrowsing(url);
        if (flagged) {
            await this.threatService.createThreat(
                {
                    type: ThreatType.PHISHING_LINK,
                    severity: 'high',
                    encryptedInfo: `Phishing URL detected: ${url}`,
                },
                userId
            );
            this.logger.warn(`Phishing link detected: ${url}`);
        }
    }

    private async checkGoogleSafeBrowsing(url: string): Promise<boolean> {
        if (!this.shouldRun('CHECK_SAFE_BROWSING')) {
            this.logger.warn('Google Safe Browsing check skipped (disabled or non-production)');
            return false;
        }
        const key = this.getFirstEnv(['GOOGLE_SAFE_BROWSING_KEY', 'SAFE_BROWSING_API_KEY']);
        if (!key) {
            this.logger.warn('Google Safe Browsing API key missing — skipping');
            return false;
        }
        try {
            const payload = {
                client: { clientId: 'journalist-threat-app', clientVersion: '1.0.0' },
                threatInfo: {
                    threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
                    platformTypes: ['ANY_PLATFORM'],
                    threatEntryTypes: ['URL'],
                    threatEntries: [{ url }],
                },
            };
            const { data } = await axios.post<{ matches?: any[] }>(
                'https://safebrowsing.googleapis.com/v4/threatMatches:find',
                payload,
                { params: { key } }
            );
            return Array.isArray(data?.matches) && data.matches.length > 0;
        } catch (error: any) {
            this.logger.error(`Google Safe Browsing check failed: ${error?.message || error}`);
            return false;
        }
    }

    async detectAccountTakeover(userId: string, unusualBehavior: string) {
        await this.threatService.createThreat(
            {
                type: ThreatType.ACCOUNT_TAKEOVER_ATTEMPT,
                severity: 'critical',
                encryptedInfo: `Detected account takeover pattern: ${unusualBehavior}`,
            },
            userId
        );
        this.logger.warn(`Account takeover attempt detected for user ${userId}`);
    }

    async detectDoxingAttempt(message: string, userId: string) {
        const containsPII =
            /\b\d{3}[-.]?\d{3}[-.]?\d{4}\b/.test(message) ||
            message.toLowerCase().includes('home address') ||
            message.toLowerCase().includes('id number');

        if (containsPII) {
            await this.threatService.createThreat(
                {
                    type: ThreatType.DOXING_OR_HARASSMENT,
                    severity: 'high',
                    encryptedInfo: 'Possible doxing detected in message',
                },
                userId
            );
            this.logger.warn(`Possible doxing attempt detected from user ${userId}`);
        }
    }

    async detectSpywareFromFile(fileHash: string, userId: string) {
        if (!this.shouldRun('CHECK_VIRUSTOTAL')) {
            this.logger.warn('VirusTotal check skipped (disabled or non-production)');
            return;
        }
        const key = process.env.VIRUSTOTAL_API_KEY;
        if (!key) {
            this.logger.warn('VirusTotal API key missing — skipping');
            return;
        }
        try {
            const url = `https://www.virustotal.com/api/v3/files/${fileHash}`;
            const { data } = await axios.get<VirusTotalResponse>(url, {
                headers: { 'x-apikey': key },
            });
            const stats = data?.data?.attributes?.last_analysis_stats;
            const malwareFound = (stats?.malicious ?? 0) > 0;
            if (malwareFound) {
                await this.threatService.createThreat(
                    {
                        type: ThreatType.SPYWARE_DETECTED,
                        severity: 'critical',
                        encryptedInfo: `Malicious file detected with hash ${fileHash}`,
                    },
                    userId
                );
                this.logger.warn(`Spyware detected for user ${userId}`);
            }
        } catch (error: any) {
            this.logger.error(`VirusTotal file scan failed: ${error?.message || error}`);
        }
    }

    /* ======================================================
       HELPERS
    ====================================================== */

    // In prod: flags default to ON. In dev/test: flags default to OFF.
    private shouldRun(flagName: string): boolean {
        const isProd = process.env.NODE_ENV === 'production';
        const raw = process.env[flagName];
        if (raw === undefined) return isProd; // default by environment
        return ['true', '1', 'yes', 'on'].includes(String(raw).toLowerCase());
    }

    private getFirstEnv(names: string[]): string | undefined {
        for (const n of names) {
            const v = process.env[n];
            if (v && String(v).trim().length > 0) return v;
        }
        return undefined;
    }

    private isUnusualUserAgent(userAgent: string): boolean {
        const knownAgents = ['Mozilla/5.0', 'Chrome', 'Safari'];
        return !knownAgents.some((agent) => userAgent?.includes(agent));
    }

    private extractUrls(text: string): string[] {
        const urlRegex = /(https?:\/\/[^\s]+)/gi;
        return text.match(urlRegex) || [];
    }
}
