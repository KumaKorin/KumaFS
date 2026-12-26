import { Box, useTheme } from '@mui/material';

interface Props {
  size?: number;
}

/** Material 3 Expressive scalloped/clover geometric emblem for KumaFS. */
export default function KumaLogo({ size = 40 }: Props) {
  const theme = useTheme();
  const md3 = theme.palette.md3;
  const iconSize = Math.round(size * 0.54);

  return (
    <Box
      sx={{
        position: 'relative',
        width: size,
        height: size,
        flexShrink: 0,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        color: md3.onPrimaryContainer,
        transition: 'transform 260ms cubic-bezier(0.34, 1.36, 0.64, 1)',
        '&:hover': {
          transform: 'rotate(-6deg) scale(1.06)',
        },
      }}
    >
      <svg
        width={size}
        height={size}
        viewBox="0 0 64 64"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        style={{ position: 'absolute', inset: 0 }}
      >
        <path
          d="M32 3C37.9 3 41.2 7.8 46.2 9.6C51.2 11.4 56.8 11.5 59.4 16.2C62 20.9 59.7 26.2 60.4 31.6C61.1 37 64 41.9 61.1 46.6C58.2 51.3 52.5 51.6 47.7 54.4C42.9 57.2 38.2 61.5 32 61.5C25.8 61.5 21.1 57.2 16.3 54.4C11.5 51.6 5.8 51.3 2.9 46.6C0 41.9 2.9 37 3.6 31.6C4.3 26.2 2 20.9 4.6 16.2C7.2 11.5 12.8 11.4 17.8 9.6C22.8 7.8 26.1 3 32 3Z"
          fill={md3.primaryContainer}
        />
      </svg>
      <svg
        width={iconSize}
        height={iconSize}
        viewBox="0 0 24 24"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        style={{ position: 'relative', zIndex: 1 }}
      >
        <circle cx="6.2" cy="6.2" r="2.7" fill="currentColor" opacity="0.92" />
        <circle cx="17.8" cy="6.2" r="2.7" fill="currentColor" opacity="0.92" />
        <rect x="4" y="7" width="16" height="13" rx="6.2" fill="currentColor" />
        <rect x="8" y="11.2" width="8" height="2" rx="1" fill={md3.primaryContainer} />
        <rect x="9.5" y="14.7" width="5" height="2" rx="1" fill={md3.primaryContainer} />
      </svg>
    </Box>
  );
}
