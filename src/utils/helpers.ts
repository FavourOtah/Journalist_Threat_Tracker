
export function getFullName(user: { firstName?: string | null; lastName?: string | null }): string {
    const first = user.firstName ?? 'User';
    const last = user.lastName ?? '';
    return `${first} ${last}`.trim();
}
