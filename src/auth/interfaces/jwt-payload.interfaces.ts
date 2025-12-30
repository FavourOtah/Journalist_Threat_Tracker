
export interface JwtPayload {
    sub: string;        // user ID
    email: string;
    role: string;       // or use `Role` enum
}
