import {
    Body,
    Controller,
    Post,
    ValidationPipe,
    Req,
    Res,
    UseGuards,
    ForbiddenException,
} from '@nestjs/common';
import { AuthService } from './auth.service';
import { AuthDto, CreateUserDto } from './dto';
import { Request, Response } from 'express';
import { JwtGuard, JwtRefreshGuard } from './guard';
import { JwtPayload } from './interfaces/jwt-payload.interfaces';
import { setAuthCookies } from 'src/utils/cookie.utils';

@Controller('auth')
export class AuthController {
    constructor(private authService: AuthService) { }

    //sign up 
    @Post('signup')
    async signup(
        @Body(ValidationPipe) dto: CreateUserDto,
        @Res({ passthrough: true }) res: Response,
    ) {
        const { jwt, userInfo } = await this.authService.signup(dto);

        // Set access and refresh token in secure HTTP-only cookie
        setAuthCookies(res, jwt.access_token, jwt.refresh_token)


        return {
            access_token: jwt.access_token,
            user: userInfo,
        };
    }



    //signin login
    @Post('signin')
    async signin(
        @Body() dto: AuthDto,
        @Req() req: Request,
        @Res({ passthrough: true }) res: Response,
    ) {
        console.log('Signin route hit')


        const { tokens, userInfo } = await this.authService.signin(dto, req);


        // //setting tokens
        setAuthCookies(res, tokens.access_token, tokens.refresh_token)

        return {
            message: 'Access token is now a cookie.',
            userData: userInfo
        };
    }


    //logout signout
    @UseGuards(JwtGuard)
    @Post('logout')
    async logout(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
        const user = req.user as JwtPayload;
        const userId = user.sub

        if (!userId) {
            throw new ForbiddenException('User not found')
        };

        await this.authService.logout(userId)

        //clearing the refresh token cookie
        res.clearCookie('refresh_token', {
            httpOnly: true,
            secure: true,                        // true only in prod (HTTPS required)
            sameSite: 'none',
            path: '/auth/refresh',
        })

        res.clearCookie('access_token', {
            httpOnly: true,
            secure: true,                        // true only in prod (HTTPS required)
            sameSite: 'none',
            path: '/',
        })

        return { message: 'Logged out successfully' };
    }


    @UseGuards(JwtRefreshGuard)
    @Post('refresh')
    async refreshTokens(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
        const user = req.user as { id: string };
        const refreshToken = req.cookies['refresh_token'];

        if (!user?.id || !refreshToken) {
            throw new ForbiddenException('Invalid refresh request');
        }

        const tokens = await this.authService.refreshTokens(user.id, refreshToken);

        // Set new refresh token in cookie
        res.cookie('refresh_token', tokens.refresh_token, {
            httpOnly: true,
            secure: false,
            sameSite: 'lax',
            path: '/auth/refresh',
            maxAge: 7 * 24 * 60 * 60 * 1000,
        });


        //Setting the new access token in cookie
        res.cookie('access_token', tokens.access_token, {
            httpOnly: true,
            secure: false,
            sameSite: 'strict',
            path: '/',
            maxAge: 15 * 60 * 1000
        })



        return {
            access_token: tokens.access_token,
            message: 'successfully refreshed.'
        };
    }
}








