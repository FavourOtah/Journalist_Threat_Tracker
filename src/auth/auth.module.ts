import { Module } from '@nestjs/common';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';
import { JwtModule } from '@nestjs/jwt';
import { JwtRefreshStrategy, JwtStrategy } from './strategy';
import { ThreatModule } from 'src/threat/threat.module';
import { TokenModule } from 'src/token/token.module';


@Module({
    imports: [JwtModule.register({}), ThreatModule, TokenModule],
    controllers: [AuthController],
    providers: [AuthService, JwtStrategy, JwtRefreshStrategy]
})
export class AuthModule { }
