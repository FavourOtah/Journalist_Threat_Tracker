// utils/setAuthCookies.ts
import { Response } from 'express';

export function setAuthCookies(res: Response, accessToken: string, refreshToken: string) {
    const isProd = process.env.NODE_ENV === 'production';

    res.cookie('refresh_token', refreshToken, {
        httpOnly: true,
        secure: true,                        // true only in prod (HTTPS required)
        sameSite: 'none',
        path: '/auth/refresh',
        maxAge: 7 * 24 * 60 * 60 * 1000,       // 7 days
    });

    res.cookie('access_token', accessToken, {
        httpOnly: true,
        secure: true,
        sameSite: 'none',
        path: '/',                             // send with every request
        maxAge: 15 * 60 * 1000,                // 15 minutes
    });
}
