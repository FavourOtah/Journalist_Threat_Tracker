import { ForbiddenException, Injectable, Req, Logger } from "@nestjs/common";
import { PrismaService } from "src/prisma/prisma.service";
import { AuthDto, CreateUserDto } from "./dto";
import * as argon from 'argon2'
import { PrismaClientKnownRequestError } from "generated/prisma/runtime/library";
import { JwtService } from "@nestjs/jwt";
import { ConfigService } from "@nestjs/config";
import { ThreatDetectionService } from "src/threat/threat-detection.service";
import { Request } from "express";
import { TokenService } from "src/token/token.service";


@Injectable()
export class AuthService {
    private readonly logger = new Logger(AuthService.name)
    constructor(
        private prisma: PrismaService,
        private jwt: JwtService,
        private config: ConfigService,
        private tokenService: TokenService,
        private threatDetectionService: ThreatDetectionService,
    ) { }


    //SIGN UP SERVICE
    async signup(dto: CreateUserDto) {
        //generate the password hash
        const hash = await argon.hash(dto.password)

        try {
            //save the new user in the db
            const user = await this.prisma.user.create({
                data: {
                    email: dto.email,
                    password: hash,
                    firstName: dto.firstname,
                    lastName: dto.lastname
                },

            })

            //returning the saved user
            const { password, ...userData } = user;

            //awaiting JWT creation
            const jwt = await this.tokenService.signTokens({ sub: user.id, email: user.email, role: user.role })

            //Hasshing the refresh token
            await this.updateRefreshToken(user.id, jwt.refresh_token);

            return {
                jwt,
                userInfo: userData
            }

        } catch (error) {
            if (error instanceof PrismaClientKnownRequestError && error.code === 'P2002') {
                throw new ForbiddenException('Credentials taken')
            }

            throw new Error('Signup failed');
        }



    }

    // SIGNIN SERVICE 
    async signin(dto: AuthDto, req: Request) {
        // 1. Extract IP in a robust way (behind proxies/load balancers)
        const ipAddress =
            (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() ||
            req.ip ||
            (req.socket && (req.socket as any).remoteAddress) ||
            'unknown';

        const userAgent = (req.headers['user-agent'] as string) || 'unknown';

        // 2. Retrieve user from DB
        const user = await this.prisma.user.findUnique({
            where: { email: dto.email },
        });

        // 3. Validate password (if user exists)
        const isPasswordValid = user ? await argon.verify(user.password, dto.password) : false;

        // 4. If user exists, create login log and fetch recent logs in one transaction
        let loginLog: any = null;
        let recentLogs: any[] = [];

        if (user) {
            const twoMinsAgo = new Date(Date.now() - 2 * 60 * 1000);

            const txResults = await this.prisma.$transaction([
                // create current log
                this.prisma.loginLog.create({
                    data: {
                        userId: user.id,
                        ipAddress,
                        userAgent,
                        success: isPasswordValid,
                    },
                }),
                // fetch recent logs (including the one we just created) for analysis
                this.prisma.loginLog.findMany({
                    where: {
                        userId: user.id,
                        createdAt: { gte: twoMinsAgo },
                    },
                    orderBy: { createdAt: 'desc' },
                    take: 6, // a small window, adjust if needed
                }),
            ]);

            loginLog = txResults[0];
            recentLogs = txResults[1];
        }

        // 5. Analyze recent logs and compute risk score
        if (user && loginLog) {
            // recentLogs[0] is the current loginLog we just created
            const priorLogs = recentLogs.slice(1); // exclude current attempt
            const failedAttempts = priorLogs.filter(l => !l.success).length;
            const lastIp = priorLogs[0]?.ipAddress;
            const lastAgent = priorLogs[0]?.userAgent;

            // Risk scoring: tune weights as you like
            let riskScore = 0;
            if (failedAttempts >= 5) riskScore += 5;
            if (lastIp && lastIp !== ipAddress) riskScore += 3;
            if (lastAgent && lastAgent !== userAgent) riskScore += 2;

            const RISK_THRESHOLD = 5; // >= this will be considered high risk

            // Call the centralized detection (external API checks etc.)
            // This is async and may create threat records in DB
            try {
                await this.threatDetectionService.analyzeLoginEvent(user.id, ipAddress, userAgent, failedAttempts);
            } catch (err) {
                // don't fail the whole login on external API problems — just log
                this.logger?.error?.(`Threat analysis failed: ${err?.message || err}`);
            }

            // If risk is high, create a takeover threat and block issuing tokens
            if (riskScore >= RISK_THRESHOLD) {
                await this.threatDetectionService.detectAccountTakeover(
                    user.id,
                    `Risk score ${riskScore} (failed:${failedAttempts} ipChange:${lastIp && lastIp !== ipAddress} uaChange:${lastAgent && lastAgent !== userAgent})`
                );

                // Optionally: force additional flow (MFA, email confirmation) instead of outright blocking.
                throw new ForbiddenException(
                    'Login blocked due to suspicious activity. Please verify via your recovery method or contact support.'
                );
            }
        }

        // 6. If auth failed, return error (after logging was created above)
        if (!user || !isPasswordValid) {
            throw new ForbiddenException('Credentials incorrect');
        }

        // 7. Generate tokens & rotate refresh token
        const tokens = await this.tokenService.signTokens({
            sub: user.id,
            email: user.email,
            role: user.role,
        });



        await this.updateRefreshToken(user.id, tokens.refresh_token);

        // 8. Find last successful login (prior to this one) for response
        let lastSuccessfulLogin: Date | null = null;
        if (Array.isArray(recentLogs) && recentLogs.length > 1) {
            const priorSuccessful = recentLogs.slice(1).find(l => l.success);
            lastSuccessfulLogin = priorSuccessful ? priorSuccessful.createdAt : null;
        }

        // 9. Return tokens, safe user info and traceability info
        const { password, hashedRefreshToken, ...safeUserData } = user;

        return {
            tokens,
            userInfo: safeUserData,
            lastSuccessfulLogin,
            loginLogId: loginLog?.id ?? null,
        };
    }



    //LOG OUT SERVICE
    async logout(userId: string) {
        // removing the hashed refresh token
        await this.prisma.user.update({
            where: { id: userId },
            data: { hashedRefreshToken: null }
        })
    }


    async refreshTokens(userId: string, refreshToken: string) {

        const user = await this.prisma.user.findUnique({
            where: { id: userId }
        });

        if (!user || !user.hashedRefreshToken) {
            throw new ForbiddenException('Access Denied');
        }
        const isValid = await argon.verify(user.hashedRefreshToken, refreshToken)
        if (!isValid) {
            throw new ForbiddenException('Invalid refresh token');

        }

        const tokens = await this.tokenService.signTokens({ sub: user.id, email: user.email, role: user.role });
        await this.updateRefreshToken(user.id, tokens.refresh_token)

        return {

            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token
        }
    }


    async updateRefreshToken(userId: string, refreshToken: string) {
        const hashed = await argon.hash(refreshToken);
        await this.prisma.user.update({
            where: { id: userId },
            data: {
                hashedRefreshToken: hashed,
            }
        })
    }


}

