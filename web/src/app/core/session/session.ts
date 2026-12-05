import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { catchError, defer, firstValueFrom, map, Observable, of, switchMap } from 'rxjs';
import { SessionService } from './session.service';

type NoSessionView = components['schemas']['NoSessionView'];
type PendingSessionView = components['schemas']['PendingSessionView'];
type Problem = components['schemas']['Problem'];
type SessionView = components['schemas']['SessionView'];
type SignIn = components['schemas']['SignIn'];
type SignedOutView = components['schemas']['SignedOutView'];

/** What the server last answered about this browser's session: never a token. */
export type SessionState =
  | { readonly status: 'unknown' }
  | { readonly status: 'anonymous'; readonly view?: SignedOutView }
  | { readonly status: 'pending'; readonly view: PendingSessionView }
  | { readonly status: 'authenticated'; readonly view: SessionView };

const NOTHING_OFFERED: SessionState = { status: 'anonymous' };

function isSignedOut(view: NoSessionView): view is SignedOutView {
  return 'signIn' in view.affordances;
}

function withoutSession(view: NoSessionView): SessionState {
  return isSignedOut(view) ? { status: 'anonymous', view } : { status: 'pending', view };
}

function answerTo(refusal: unknown): SessionState {
  return refusal instanceof HttpErrorResponse && refusal.status === 401 && refusal.error
    ? withoutSession(refusal.error as NoSessionView)
    : NOTHING_OFFERED;
}

/** The session, held at the root: the only state the SPA keeps beyond a route. */
@Injectable({ providedIn: 'root' })
export class Session {
  private readonly server = inject(SessionService);
  private readonly current = signal<SessionState>({ status: 'unknown' });

  readonly state = this.current.asReadonly();
  readonly isAuthenticated = computed(() => this.current().status === 'authenticated');

  load(): Promise<void> {
    return firstValueFrom(this.read());
  }

  /** Signs in as the signed-out view offered; a refusal answers its problem. */
  signIn(credentials: SignIn): Promise<Problem | undefined> {
    const state = this.current();
    if (state.status !== 'anonymous' || state.view === undefined) {
      return Promise.resolve(undefined);
    }
    return firstValueFrom(
      this.server.signIn(state.view.affordances.signIn, credentials).pipe(
        map((answer) => {
          this.current.set(
            answer.status === 202
              ? { status: 'pending', view: answer.body as PendingSessionView }
              : { status: 'authenticated', view: answer.body as SessionView },
          );
          return undefined;
        }),
        catchError((refusal: HttpErrorResponse) => of(refusal.error as Problem)),
      ),
    );
  }

  /** Holds the session the server answered when the second step completed it. */
  completed(view: SessionView): void {
    if (this.current().status === 'pending') {
      this.current.set({ status: 'authenticated', view });
    }
  }

  /** Signs out as the session offered, then holds what a signed-out visitor is offered. */
  signOut(): Promise<void> {
    const state = this.current();
    if (state.status !== 'authenticated' && state.status !== 'pending') {
      return Promise.resolve();
    }
    return firstValueFrom(
      this.server.signOut(state.view.affordances.signOut).pipe(switchMap(() => this.ended())),
    );
  }

  /** Ends a session the server no longer honours. */
  end(): Promise<void> {
    return firstValueFrom(this.ended());
  }

  private ended(): Observable<void> {
    return defer(() => {
      this.current.set(NOTHING_OFFERED);
      return this.read();
    });
  }

  private read(): Observable<void> {
    return this.server.read().pipe(
      map((view): SessionState => ({ status: 'authenticated', view })),
      catchError((refusal: unknown) => of(answerTo(refusal))),
      map((state) => this.current.set(state)),
    );
  }
}
