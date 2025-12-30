import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { PassportStrategy } from "@nestjs/passport";
import { Request, RequestHandler } from "express";
import { ExtractJwt, Strategy } from "passport-jwt";
import { PrismaService } from "src/prisma/prisma.service";


//making my frontend alos read cookies

function cookieExtractor(req: Request): string | null {
    if (req && req.cookies) {
        return req.cookies['access_token'] || null; // replace with your cookie name
    }
    return null;
}

export default cookieExtractor;


@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy, 'jwt') {
    constructor(config: ConfigService, private prisma: PrismaService) {/*using private makes it possible for us to be able to recall the instance using this. */
        super({
            jwtFromRequest: ExtractJwt.fromExtractors([
                cookieExtractor,
                ExtractJwt.fromAuthHeaderAsBearerToken()
            ]),
            secretOrKey: config.get('JWT_SECRET')!,
        });
    }
    async validate(payload: { sub: string, email: string, role: string }) {
        console.log('JWT payload:', payload);

        const user = await this.prisma.user.findUnique({
            where: {
                id: payload.sub
            }
        });

        console.log('DB user found:', user);

        if (!user) return null;


        return {
            sub: user.id,
            email: user.email,
            role: user.role
        };

    }
}