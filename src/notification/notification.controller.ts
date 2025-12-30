import {
    Controller,
    Get,
    Query,
    UseGuards
} from '@nestjs/common';
import * as fs from 'fs';
import * as path from 'path';
import * as hbs from 'handlebars';
import { JwtGuard, RolesGuard } from 'src/auth/guard';
import { Role } from 'generated/prisma';
import { RoleDecorator } from 'src/auth/decorator';

@Controller('dev')
@UseGuards(JwtGuard, RolesGuard)
export class NotificationController {
    @RoleDecorator(Role.ADMIN)
    @Get('preview-email')
    getPreviewEmailHtml(
        @Query('type') type = 'Phishing',
        @Query('ip') ip = '123.45.67.89',
        @Query('browser') browser = 'Firefox',
        @Query('location') location = 'Lagos'
    ) {
        const filePath = path.join(process.cwd(), 'src', 'notification', 'templates', 'user-threat-report.hbs');

        if (!fs.existsSync(filePath)) {
            return '⚠️ Email template not found.';
        }

        const source = fs.readFileSync(filePath, 'utf8');
        const compiled = hbs.compile(source);

        const html = compiled({
            type,
            metadata: {
                ipAddress: ip,
                browser,
                location,
            },
        });

        return html;
    }
}
