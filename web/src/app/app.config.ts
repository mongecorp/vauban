import { provideHttpClient, withFetch, withInterceptors } from '@angular/common/http';
import {
  ApplicationConfig,
  inject,
  provideAppInitializer,
  provideBrowserGlobalErrorListeners,
} from '@angular/core';
import { provideRouter, TitleStrategy, withComponentInputBinding } from '@angular/router';
import { provideNgIconsConfig, withContentSecurityPolicy } from '@ng-icons/core';
import { routes } from './app.routes';
import { ApiHome } from '@core/api-home/api-home';
import { AppTitleStrategy } from '@core/configuration/title-strategy';
import { endsSessionOnUnauthorized } from '@core/session/session-ended.interceptor';
import { Session } from '@core/session/session';
import { Theme } from '@core/theme/theme';

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    provideNgIconsConfig({}, withContentSecurityPolicy()),
    provideHttpClient(withFetch(), withInterceptors([endsSessionOnUnauthorized])),
    provideRouter(routes, withComponentInputBinding()),
    { provide: TitleStrategy, useClass: AppTitleStrategy },
    provideAppInitializer(() => void inject(Theme)),
    provideAppInitializer(() => inject(Session).load()),
    provideAppInitializer(() => inject(ApiHome).load()),
  ],
};
