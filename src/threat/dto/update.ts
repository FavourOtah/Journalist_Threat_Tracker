import { IsIn, IsOptional, IsString } from "class-validator";


export class updateThreatStatusDto {
    @IsIn(['new', 'investigating', 'resolved', 'false_positive', 'ignored'])
    status: string;


    @IsOptional()
    @IsString()
    notes?: string;
}