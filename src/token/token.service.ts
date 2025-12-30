import { Injectable } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { ConfigService } from '@nestjs/config';
import { JwtPayload } from 'src/auth/interfaces/jwt-payload.interfaces';

@Injectable()
export class TokenService {
    constructor(
        private jwt: JwtService,
        private config: ConfigService
    ) { }

    async signAccessToken(payload: JwtPayload): Promise<string> {
        return this.jwt.signAsync(payload, {
            secret: this.config.get<string>('JWT_SECRET'),
            expiresIn: '15m',
        });
    }

    async signRefreshToken(payload: JwtPayload): Promise<string> {
        return this.jwt.signAsync(payload, {
            secret: this.config.get<string>('JWT_REFRESH_SECRET'),
            expiresIn: '7d',
        });
    }

    async signTokens(payload: JwtPayload): Promise<{ access_token: string; refresh_token: string }> {
        const access_token = await this.signAccessToken(payload);
        const refresh_token = await this.signRefreshToken(payload);
        return { access_token, refresh_token };
    }


    async verifyRefreshToken(token: string): Promise<any> {
        return this.jwt.verifyAsync(token, {
            secret: this.config.get<string>('JWT_REFRESH_SECRET'),
        });
    }
}
