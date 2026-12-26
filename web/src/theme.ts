import { createTheme, alpha, Theme } from '@mui/material/styles';

export interface MD3PaletteTokens {
  surface: string;
  surfaceContainerLowest: string;
  surfaceContainerLow: string;
  surfaceContainer: string;
  surfaceContainerHigh: string;
  surfaceContainerHighest: string;
  onSurface: string;
  onSurfaceVariant: string;
  outline: string;
  outlineVariant: string;
  primaryContainer: string;
  onPrimaryContainer: string;
  secondaryContainer: string;
  onSecondaryContainer: string;
  tertiary: string;
  tertiaryContainer: string;
  onTertiaryContainer: string;
  errorContainer: string;
  onErrorContainer: string;
  successContainer: string;
  onSuccessContainer: string;
}

declare module '@mui/material/styles' {
  interface Palette {
    md3: MD3PaletteTokens;
  }
  interface PaletteOptions {
    md3?: MD3PaletteTokens;
  }
}

interface ExpressiveScheme {
  primary: string;
  onPrimary: string;
  secondary: string;
  onSecondary: string;
  md3: MD3PaletteTokens;
}

const EXPRESSIVE_SCHEMES: Record<'light' | 'dark', ExpressiveScheme> = {
  light: {
    primary: '#5B43D6',
    onPrimary: '#FFFFFF',
    secondary: '#006874',
    onSecondary: '#FFFFFF',
    md3: {
      surface: '#F7F6FC',
      surfaceContainerLowest: '#FFFFFF',
      surfaceContainerLow: '#F1EFFA',
      surfaceContainer: '#EAE7F5',
      surfaceContainerHigh: '#E4E0F0',
      surfaceContainerHighest: '#DDD8EB',
      onSurface: '#191822',
      onSurfaceVariant: '#484658',
      outline: '#79768C',
      outlineVariant: '#CAC6DB',
      primaryContainer: '#E5DEFF',
      onPrimaryContainer: '#1B0768',
      secondaryContainer: '#B5F0FA',
      onSecondaryContainer: '#001F24',
      tertiary: '#B83B66',
      tertiaryContainer: '#FFD9E3',
      onTertiaryContainer: '#3E001D',
      errorContainer: '#FFDAD6',
      onErrorContainer: '#410002',
      successContainer: '#C4F1D4',
      onSuccessContainer: '#052914',
    },
  },
  dark: {
    primary: '#C8BFFF',
    onPrimary: '#2C1282',
    secondary: '#7CE2F0',
    onSecondary: '#00363D',
    md3: {
      surface: '#12121A',
      surfaceContainerLowest: '#0D0D14',
      surfaceContainerLow: '#1A1A24',
      surfaceContainer: '#20202C',
      surfaceContainerHigh: '#2A2B39',
      surfaceContainerHighest: '#353646',
      onSurface: '#E8E6F2',
      onSurfaceVariant: '#C6C4D6',
      outline: '#908EA3',
      outlineVariant: '#464559',
      primaryContainer: '#4328B8',
      onPrimaryContainer: '#E5DEFF',
      secondaryContainer: '#004F58',
      onSecondaryContainer: '#B5F0FA',
      tertiary: '#FFB1C7',
      tertiaryContainer: '#8E204B',
      onTertiaryContainer: '#FFD9E3',
      errorContainer: '#93000A',
      onErrorContainer: '#FFDAD6',
      successContainer: '#12512B',
      onSuccessContainer: '#C4F1D4',
    },
  },
};

const SPRING_EASING = 'cubic-bezier(0.34, 1.36, 0.64, 1)';
const SPRING_SETTLE = 'cubic-bezier(0.22, 1.28, 0.36, 1)';

export function createExpressiveTheme(mode: 'light' | 'dark'): Theme {
  const isDark = mode === 'dark';
  const def = EXPRESSIVE_SCHEMES[mode];
  const t = def.md3;

  return createTheme({
    palette: {
      mode,
      primary: {
        main: def.primary,
        contrastText: def.onPrimary,
      },
      secondary: {
        main: def.secondary,
        contrastText: def.onSecondary,
      },
      error: {
        main: isDark ? '#FFB4AB' : '#BA1A1A',
      },
      success: {
        main: isDark ? '#7DD89E' : '#126B35',
      },
      warning: {
        main: isDark ? '#FFB951' : '#9A6700',
      },
      background: {
        default: t.surface,
        paper: isDark ? t.surfaceContainerLow : t.surfaceContainerLowest,
      },
      text: {
        primary: t.onSurface,
        secondary: t.onSurfaceVariant,
      },
      divider: alpha(t.outlineVariant, 0.6),
      md3: t,
    },
    shape: {
      borderRadius: 16,
    },
    typography: {
      fontFamily: "'Segoe UI Variable Display', 'Segoe UI', 'Inter', 'Noto Sans SC', system-ui, -apple-system, sans-serif",
      h4: { fontWeight: 800, fontSize: '1.85rem', lineHeight: 1.2, letterSpacing: '-0.03em' },
      h5: { fontWeight: 700, fontSize: '1.4rem', lineHeight: 1.25, letterSpacing: '-0.02em' },
      h6: { fontWeight: 700, fontSize: '1.08rem', lineHeight: 1.3, letterSpacing: '-0.015em' },
      subtitle1: { fontWeight: 700, fontSize: '0.98rem', letterSpacing: '-0.01em' },
      subtitle2: { fontWeight: 600, fontSize: '0.88rem' },
      button: { textTransform: 'none', fontWeight: 600, letterSpacing: '0.01em' },
    },
    components: {
      MuiCssBaseline: {
        styleOverrides: {
          '@keyframes m3eFadeSlide': {
            from: { opacity: 0, transform: 'translateY(12px) scale(0.99)' },
            to: { opacity: 1, transform: 'translateY(0) scale(1)' },
          },
          '@keyframes m3eDialogIn': {
            from: { opacity: 0, transform: 'scale(0.95) translateY(8px)' },
            to: { opacity: 1, transform: 'scale(1) translateY(0)' },
          },
          '@keyframes m3ePulse': {
            '0%, 100%': { opacity: 1, transform: 'scale(1)' },
            '50%': { opacity: 0.5, transform: 'scale(0.8)' },
          },
          '*': {
            boxSizing: 'border-box',
          },
          body: {
            backgroundColor: t.surface,
            color: t.onSurface,
            margin: 0,
            scrollbarColor: `${t.outlineVariant} transparent`,
          },
          code: {
            fontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace",
          },
          pre: {
            fontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace",
          },
          '.md3-page': {
            animation: `m3eFadeSlide 320ms ${SPRING_SETTLE} both`,
          },
          '.m3e-pulse-dot': {
            animation: 'm3ePulse 2.2s ease-in-out infinite',
          },
        },
      },
      MuiPaper: {
        defaultProps: { elevation: 0 },
        styleOverrides: {
          root: { backgroundImage: 'none' },
          rounded: { borderRadius: 24 },
        },
      },
      MuiCard: {
        defaultProps: { elevation: 0 },
        styleOverrides: {
          root: {
            borderRadius: 24,
            backgroundColor: isDark ? t.surfaceContainerLow : t.surfaceContainerLowest,
            border: `1px solid ${alpha(t.outlineVariant, isDark ? 0.38 : 0.45)}`,
            transition: `transform 260ms ${SPRING_EASING}, box-shadow 240ms ease, border-color 220ms ease, background-color 220ms ease`,
            '&.m3e-card-hover:hover, &.md3-card-hover:hover': {
              transform: 'translateY(-4px)',
              backgroundColor: isDark ? t.surfaceContainer : t.surfaceContainerLow,
              borderColor: alpha(def.primary, isDark ? 0.58 : 0.44),
              boxShadow: isDark
                ? `0 12px 28px rgba(0, 0, 0, 0.42), 0 0 0 1px ${alpha(def.primary, 0.2)}`
                : `0 10px 26px ${alpha(def.primary, 0.14)}`,
              '& .m3e-kpi-icon': {
                transform: 'scale(1.08) rotate(-4deg)',
              },
            },
          },
        },
      },
      MuiButton: {
        defaultProps: { disableElevation: true },
        styleOverrides: {
          root: {
            borderRadius: 9999,
            paddingLeft: 22,
            paddingRight: 22,
            minHeight: 42,
            whiteSpace: 'nowrap',
            flexShrink: 0,
            transition: `border-radius 220ms ${SPRING_EASING}, transform 180ms ${SPRING_EASING}, background-color 180ms ease, border-color 180ms ease`,
            '&:active': {
              borderRadius: 12,
              transform: 'scale(0.97)',
            },
          },
          sizeSmall: {
            paddingLeft: 16,
            paddingRight: 16,
            minHeight: 36,
          },
          sizeLarge: {
            minHeight: 48,
            paddingLeft: 28,
            paddingRight: 28,
            fontSize: '0.96rem',
          },
          outlined: {
            borderColor: alpha(t.outline, 0.72),
            color: def.primary,
            '&:hover': {
              borderColor: def.primary,
              backgroundColor: alpha(def.primary, 0.08),
            },
          },
          containedSecondary: {
            backgroundColor: t.secondaryContainer,
            color: t.onSecondaryContainer,
            '&:hover': {
              backgroundColor: t.secondaryContainer,
              filter: isDark ? 'brightness(1.12)' : 'brightness(0.95)',
            },
          },
        },
      },
      MuiFab: {
        styleOverrides: {
          root: {
            borderRadius: 20,
            minHeight: 50,
            paddingLeft: 22,
            paddingRight: 24,
            boxShadow: isDark
              ? '0 6px 18px rgba(0,0,0,0.42)'
              : '0 4px 14px rgba(91,67,214,0.22)',
            textTransform: 'none',
            fontWeight: 600,
            whiteSpace: 'nowrap',
            flexShrink: 0,
            transition: `border-radius 260ms ${SPRING_EASING}, transform 220ms ${SPRING_EASING}, box-shadow 220ms ease, background-color 180ms ease`,
            '&:hover': {
              borderRadius: 28,
              transform: 'translateY(-1px) scale(1.02)',
            },
            '&:active': {
              borderRadius: 14,
              transform: 'scale(0.96)',
            },
          },
        },
      },
      MuiChip: {
        styleOverrides: {
          root: {
            borderRadius: 9999,
            fontWeight: 600,
            letterSpacing: '0.01em',
          },
          outlined: {
            borderColor: alpha(t.outline, 0.55),
          },
        },
      },
      MuiDialog: {
        styleOverrides: {
          paper: {
            borderRadius: 28,
            backgroundColor: t.surfaceContainerHigh,
            border: `1px solid ${alpha(t.outlineVariant, 0.45)}`,
            animation: `m3eDialogIn 240ms ${SPRING_EASING} both`,
          },
        },
      },
      MuiDialogTitle: {
        styleOverrides: {
          root: {
            padding: '22px 28px 16px',
            fontWeight: 700,
            fontSize: '1.3rem',
            letterSpacing: '-0.02em',
          },
        },
      },
      MuiDialogContent: {
        styleOverrides: {
          root: {
            padding: '24px 28px',
            '&.MuiDialogContent-dividers': {
              paddingTop: '24px',
              paddingBottom: '24px',
              borderColor: alpha(t.outlineVariant, 0.5),
            },
          },
        },
      },
      MuiDialogActions: {
        styleOverrides: {
          root: {
            padding: '16px 28px 22px',
            gap: 8,
          },
        },
      },
      MuiDrawer: {
        styleOverrides: {
          paper: {
            backgroundColor: isDark ? t.surfaceContainerLow : t.surfaceContainer,
            borderColor: alpha(t.outlineVariant, 0.5),
          },
        },
      },
      MuiOutlinedInput: {
        styleOverrides: {
          root: {
            borderRadius: 14,
            backgroundColor: 'transparent',
            '& fieldset': {
              borderColor: alpha(t.outline, 0.72),
            },
            '&:hover fieldset': {
              borderColor: t.onSurface,
            },
            '&.Mui-focused fieldset': {
              borderWidth: 2,
            },
          },
        },
      },
      MuiAutocomplete: {
        styleOverrides: {
          popupIndicator: {
            color: t.onSurfaceVariant,
          },
          clearIndicator: {
            color: t.onSurfaceVariant,
          },
          paper: {
            borderRadius: 18,
            backgroundColor: t.surfaceContainerHigh,
            border: `1px solid ${alpha(t.outlineVariant, 0.55)}`,
            boxShadow: isDark
              ? '0 10px 28px rgba(0,0,0,0.48)'
              : '0 8px 24px rgba(25,24,34,0.12)',
          },
        },
      },
      MuiMenu: {
        styleOverrides: {
          paper: {
            borderRadius: 18,
            backgroundColor: t.surfaceContainerHigh,
            border: `1px solid ${alpha(t.outlineVariant, 0.55)}`,
            boxShadow: isDark
              ? '0 10px 28px rgba(0,0,0,0.48)'
              : '0 8px 24px rgba(25,24,34,0.12)',
          },
        },
      },
      MuiSwitch: {
        styleOverrides: {
          root: {
            width: 52,
            height: 32,
            padding: 0,
            overflow: 'visible',
            '.MuiFormControlLabel-root &': {
              marginRight: 10,
            },
          },
          switchBase: {
            padding: 0,
            margin: 0,
            width: 32,
            height: 32,
            transition: `transform 260ms ${SPRING_EASING}`,
            '&:hover': {
              backgroundColor: alpha(t.onSurface, 0.08),
            },
            '&.Mui-checked': {
              transform: 'translateX(20px)',
              '&:hover': {
                backgroundColor: alpha(def.primary, 0.12),
              },
              '& .MuiSwitch-thumb': {
                width: 24,
                height: 24,
                backgroundColor: def.onPrimary,
              },
              '& + .MuiSwitch-track': {
                backgroundColor: def.primary,
                borderColor: def.primary,
                opacity: 1,
              },
            },
          },
          thumb: {
            width: 16,
            height: 16,
            borderRadius: '50%',
            boxShadow: 'none',
            backgroundColor: t.outline,
            transition: `width 200ms ${SPRING_EASING}, height 200ms ${SPRING_EASING}, background-color 180ms ease`,
          },
          track: {
            borderRadius: 9999,
            border: `2px solid ${t.outline}`,
            backgroundColor: t.surfaceContainerHighest,
            opacity: 1,
            transition: 'background-color 200ms ease, border-color 200ms ease',
          },
        },
      },
      MuiFormControlLabel: {
        styleOverrides: {
          root: {
            flexShrink: 0,
            marginLeft: 0,
            '& .MuiFormControlLabel-label': {
              whiteSpace: 'nowrap',
            },
          },
        },
      },
      MuiListItemButton: {
        styleOverrides: {
          root: {
            borderRadius: 9999,
            marginBottom: 4,
            paddingLeft: 18,
            paddingRight: 18,
            minHeight: 48,
            transition: `border-radius 220ms ${SPRING_EASING}, background-color 180ms ease, color 180ms ease, transform 180ms ${SPRING_EASING}`,
            '&:active': {
              borderRadius: 14,
              transform: 'scale(0.98)',
            },
            '&.Mui-selected': {
              backgroundColor: t.primaryContainer,
              color: t.onPrimaryContainer,
              '& .MuiListItemIcon-root': {
                color: t.onPrimaryContainer,
              },
              '&:hover': {
                backgroundColor: t.primaryContainer,
                filter: isDark ? 'brightness(1.08)' : 'brightness(0.97)',
              },
            },
          },
        },
      },
      MuiLinearProgress: {
        styleOverrides: {
          root: {
            borderRadius: 9999,
            height: 12,
            backgroundColor: t.surfaceContainerHighest,
          },
          bar: {
            borderRadius: 9999,
          },
        },
      },
      MuiAccordion: {
        defaultProps: { elevation: 0, disableGutters: true },
        styleOverrides: {
          root: {
            borderRadius: '20px !important',
            backgroundColor: isDark ? t.surfaceContainer : t.surfaceContainerLow,
            border: `1px solid ${alpha(t.outlineVariant, 0.5)}`,
            '&::before': { display: 'none' },
          },
        },
      },
      MuiTableCell: {
        styleOverrides: {
          root: {
            borderBottomColor: alpha(t.outlineVariant, 0.4),
          },
          head: {
            fontWeight: 700,
            color: t.onSurfaceVariant,
            backgroundColor: isDark ? t.surfaceContainer : t.surfaceContainerLow,
          },
        },
      },
    },
  });
}
