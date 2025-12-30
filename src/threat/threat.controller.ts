import { Controller, Post, Get, Body, UseGuards, Header, Headers, UnauthorizedException, Param, Patch, Delete } from '@nestjs/common';
import { ThreatService } from './threat.service';
import { CreateThreatDto } from './dto/create-threat.dto';
import { GetUser, RoleDecorator } from 'src/auth/decorator';
import { RolesGuard } from 'src/auth/guard';
import { JwtGuard } from 'src/auth/guard';
import { Role } from 'generated/prisma';
import { CheckUrlDto } from './dto/check-url.dto';
import { ThreatDetectionService } from './threat-detection.service';
import { updateThreatStatusDto } from './dto/update';


@Controller('threats')
export class ThreatController {
    constructor(private readonly threatService: ThreatService, private readonly threatDetectionService: ThreatDetectionService) { }

    //SYSTEM
    //System or internal usage(via backend service)
    @Post('system')
    async logSystemThreat(@Body() dto: CreateThreatDto, @Headers('x-api-key') apikey: string) {
        if (apikey !== process.env.INTERNAL_API_KEY) {
            throw new UnauthorizedException('INvalid API Key')
        }

        return this.threatService.createThreat({ ...dto, detectedBy: 'SYSTEM' }, undefined)
    }


    //USER ENDPOINTS
    //User-reported threat endpoint
    @UseGuards(JwtGuard)
    @Post('report')
    async reportThreat(@Body() dto: CreateThreatDto, @GetUser('sub') userId: string) {
        const createdThreat = await this.threatService.createThreat(
            {
                ...dto,
                detectedBy: 'USER'
            },
            userId,
        );

        return {
            message: 'Threat report submitted successfully',
            data: createdThreat
        }
    }



    //getting threats reported personal user
    @UseGuards(JwtGuard)
    @Get('me')
    async getUserThreats(@GetUser('sub') userId: string) {
        const threats = await this.threatService.getUserThreats(userId);

        return {
            message: 'User threat reports retrieved succesfully',
            data: threats
        }
    }


    //checking for phishing
    @UseGuards(JwtGuard)
    @Post('check-phishing')
    async checkPhishingUrl(
        @Body() dto: CheckUrlDto,
        @GetUser('sub') userId: string,
    ) {
        const result = await this.threatDetectionService.checkUrlForPhishing(dto.url, userId);

        return {
            message: 'Phishing URL check completed',
            data: result
        }
    }


    @UseGuards(JwtGuard)
    @Get('url-scans')
    async getUserScanHistory(
        @GetUser('sub') userId: string
    ) {
        const scans = await this.threatService.getUserScanHistory(userId);
        return {
            message: 'User URL scan history retrieved successfully',
            data: scans
        }
    }



    //ADMIN
    //admin getting all threats
    @UseGuards(JwtGuard, RolesGuard)
    @RoleDecorator(Role.ADMIN)
    @Get('all')
    async getAllThreats() {

        const threats = await this.threatService.getAllThreats()


        return {
            message: 'All threats retrieved successfully',
            data: threats
        }
    }

    //endpoints getting statistics of threats
    @UseGuards(JwtGuard, RolesGuard)
    @RoleDecorator(Role.ADMIN)
    @Get('stats')
    getThreatStats() {
        return this.threatService.getThreatStatistics()
    }


    //Get single threat by ID (admin)
    @UseGuards(JwtGuard, RolesGuard)
    @RoleDecorator(Role.ADMIN)
    @Get(':id')
    async getThreatById(@Param('id') id: string) {
        const threat = await this.threatService.getThreatById(id)
        return {
            message: 'Threat retrieved successfully',
            data: threat
        };
    }


    //Update threat status (admin)
    @UseGuards(JwtGuard, RolesGuard)
    @RoleDecorator(Role.ADMIN)
    @Patch(':id/status')
    async updateThreatStatus(
        @Param('id') id: string,
        @Body() dto: updateThreatStatusDto,
    ) {
        const updatedThreat = await this.threatService.updateThreatStatus(id, dto)
        return {
            message: 'Threat status updated successfully',
            data: updatedThreat
        }
    };



    //delete threat(admin)
    @UseGuards(JwtGuard, RolesGuard)
    @RoleDecorator(Role.ADMIN)
    @Delete(':id')
    async deleteThreat(@Param('id') id: string) {
        await this.threatService.deleteThreat(id)
        return {
            message: 'Threat deleted successfully'
        }
    }

}
