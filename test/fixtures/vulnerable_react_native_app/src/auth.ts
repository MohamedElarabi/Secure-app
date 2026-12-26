import AsyncStorage from '@react-native-async-storage/async-storage';
import analytics from '@react-native-firebase/analytics';
import crashlytics from '@react-native-firebase/crashlytics';

export const API_BASE = 'http://api.vulnerable-rn.test/v1';

export async function signIn(email: string, password: string, nationalId: string) {
  const response = await fetch(`${API_BASE}/login?password=${password}&email=${email}`);
  const body = await response.json();
  const token = body.access_token;

  // Unencrypted storage for a session token.
  await AsyncStorage.setItem('authToken', token);

  // Logs the whole response, including the token.
  console.log('login response', body);
  console.debug('Authorization: Bearer ' + token);

  await analytics().logEvent('login', {
    email: email,
    national_id: nationalId,
    transfer_amount: body.balance,
  });

  await crashlytics().recordError(new Error('login failed for ' + email));
  return token;
}
