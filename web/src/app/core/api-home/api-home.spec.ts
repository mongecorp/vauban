import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { ApiHome } from './api-home';

const WAIVERS = { method: 'GET', href: '/api/waivers' };

describe('ApiHome', () => {
  let server: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    server = TestBed.inject(HttpTestingController);
  });

  afterEach(() => server.verify());

  async function loaded(answer: (request: ReturnType<HttpTestingController['expectOne']>) => void) {
    const home = TestBed.inject(ApiHome);
    const loading = home.load();
    answer(server.expectOne({ method: 'GET', url: '/api' }));
    await loading;
    return home;
  }

  it('offers no link until the home has answered', () => {
    expect(TestBed.inject(ApiHome).affordances()).toEqual({});
  });

  it('offers each link the home names', async () => {
    const home = await loaded((request) => request.flush({ affordances: { waivers: WAIVERS } }));

    expect(home.affordances().waivers).toEqual(WAIVERS);
  });

  it('offers no link when the home cannot be read', async () => {
    const home = await loaded((request) =>
      request.flush(null, { status: 503, statusText: 'Service Unavailable' }),
    );

    expect(home.affordances()).toEqual({});
  });

  it('says the home was read once it answers', async () => {
    const home = await loaded((request) => request.flush({ affordances: {} }));

    expect(home.isUnreadable()).toBe(false);
  });

  it('says the home could not be read when it fails', async () => {
    const home = await loaded((request) =>
      request.flush(null, { status: 502, statusText: 'Bad Gateway' }),
    );

    expect(home.isUnreadable()).toBe(true);
  });
});
